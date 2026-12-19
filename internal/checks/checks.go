// Package checks runs the standard quality and security tool suite
// against a project and reduces each tool's output to a list of issues,
// so the audit report shows only problems, never tool noise.
package checks

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
)

// Level ranks how severely a check finding is reported. Security is for
// the security scanners (gosec, govulncheck, and a dependency gaining a
// high-risk capability). Warning is for the correctness tools, whose
// findings are defects to fix: vet, staticcheck's bug checks, errcheck,
// nilaway, shadow, deadcode, gofmt, go test, and the capability report. Issue is for the
// best-effort advice: revive, go fix's modernizations, and
// staticcheck's style and simplification checks.
type Level string

const (
	LevelSecurity Level = "security"
	LevelWarning  Level = "warning"
	LevelIssue    Level = "issue"
)

// Issue is one problem reported by one tool, at the level its tool
// reports at. A parser sets file when Detail does not begin with the
// position of the finding, so the finding can still be placed.
type Issue struct {
	Tool   string `json:"tool"`
	Detail string `json:"detail"`
	Level  Level  `json:"level"`
	file   string
}

// Tool describes one external check: the command to run, the level its
// findings are reported at, and how to turn its output into issues. When
// Resolve is set it computes the argv for a specific project directory;
// returning no argv skips the tool for that project with the returned
// note. ParseFiles takes the place of Parse for a tool that reports whole
// files (gofmt, go fix): it leaves out the files in skipped folders
// itself, keeping vendored ones when includeVendor is set.
type Tool struct {
	Name       string
	Level      Level
	Args       []string
	Resolve    func(dir string) (args []string, note string)
	Parse      func(dir string, stdout, stderr []byte, exitCode int) []Issue
	ParseFiles func(dir string, stdout, stderr []byte, exitCode int, includeVendor bool) []Issue
}

// Options adjusts one run of the check suite.
type Options struct {
	// IncludeVendor keeps the findings located in vendor folders, which
	// are left out by default.
	IncludeVendor bool
}

// DefaultTools returns the standard check suite: gofmt (as -l, so the
// audit never rewrites files), go vet, go fix (as -diff, reported as a
// summary and likewise never applied), staticcheck, errcheck, nilaway,
// shadow, deadcode, revive, gosec, govulncheck, and go test with the race
// detector. Coverage
// artifacts are not collected.
func DefaultTools() []Tool {
	return []Tool{
		{Name: "gofmt", Level: LevelWarning, Args: []string{"gofmt", "-l", "."}, ParseFiles: parseGofmt},
		{Name: "vet", Level: LevelWarning, Args: []string{"go", "vet", "./..."}, Parse: lineParser("vet", false)},
		{Name: "gofix", Level: LevelIssue, Resolve: gofixArgs, ParseFiles: parseGofix},
		{Name: "staticcheck", Level: LevelWarning, Args: []string{"staticcheck", "./..."}, Parse: parseStaticcheck},
		{Name: "errcheck", Level: LevelWarning, Args: []string{"errcheck", "./..."}, Parse: lineParser("errcheck", false)},
		{Name: "nilaway", Level: LevelWarning, Resolve: nilawayArgs, Parse: parseNilaway},
		{Name: "shadow", Level: LevelWarning, Args: []string{"shadow", "./..."}, Parse: lineParser("shadow", false)},
		{Name: "deadcode", Level: LevelWarning, Args: []string{"deadcode", "-test", "./..."}, Parse: parseDeadcode},
		// revive exits 0 even when it prints warnings, so its output is
		// parsed regardless of exit code.
		{Name: "revive", Level: LevelIssue, Resolve: reviveArgs, Parse: lineParser("revive", true)},
		{Name: "gosec", Level: LevelSecurity, Args: []string{"gosec", "-quiet", "-fmt=json", "./..."}, Parse: parseGosec},
		{Name: "govulncheck", Level: LevelSecurity, Args: []string{"govulncheck", "-json", "./..."}, Parse: parseGovulncheck},
		{Name: "test", Level: LevelWarning, Args: []string{"go", "test", "./...", "-race", "-vet=all", "-shuffle=on", "-count=1", "-timeout=30s"}, Parse: parseGoTest},
	}
}

// gofixSupportsDiff reports whether the installed go command has the
// analysis-based `go fix -diff` mode (Go 1.26+). Without -diff, go fix
// rewrites source files — something the audit must never do — so older
// toolchains skip the check entirely. Toolchain auto-switching only ever
// selects a version at least as new as the installed one, so this is
// safe to cache across projects.
var gofixSupportsDiff = sync.OnceValue(func() bool {
	out, err := exec.Command("go", "help", "fix").CombinedOutput()
	return err == nil && bytes.Contains(out, []byte("-diff"))
})

func gofixArgs(string) ([]string, string) {
	if !gofixSupportsDiff() {
		return nil, "go fix skipped: this toolchain has no -diff mode (Go 1.26+); the audit never applies fixes"
	}
	return []string{"go", "fix", "-diff", "./..."}, ""
}

// nilawayArgs limits nilaway to the project's own modules. Left to its
// default, nilaway also analyzes the standard library and every
// dependency, and reports nil flows that start in code the project cannot
// change. Outside a module go list names a placeholder with no go.mod;
// nilaway is then skipped, so it never falls back to analyzing everything.
func nilawayArgs(dir string) ([]string, string) {
	cmd := exec.Command("go", "list", "-m", "-f", "{{if .GoMod}}{{.Path}}{{end}}")
	cmd.Dir = dir
	out, err := cmd.Output()
	modules := strings.Fields(string(out))
	if err != nil || len(modules) == 0 {
		return nil, "nilaway skipped: cannot read the project's module path"
	}
	return []string{"nilaway", "-include-pkgs=" + strings.Join(modules, ","), "-exclude-test-files", "-pretty-print=false", "./..."}, ""
}

// reviveArgs prefers a revive.toml committed in the scanned project, then
// the user's ~/.revive.toml; with neither, revive is skipped for that
// project.
func reviveArgs(dir string) ([]string, string) {
	if local := filepath.Join(dir, "revive.toml"); fileExists(local) {
		return []string{"revive", "-config", local, "./..."}, ""
	}
	if home, err := os.UserHomeDir(); err == nil {
		if cfg := filepath.Join(home, ".revive.toml"); fileExists(cfg) {
			return []string{"revive", "-config", cfg, "./..."}, ""
		}
	}
	return nil, "revive skipped: no revive.toml in project or home"
}

func fileExists(path string) bool {
	_, err := os.Stat(path)
	return err == nil
}

// Run executes each tool in dir, returning the trimmed issue list plus
// notes about anything skipped. Packages that do not build on this
// platform (e.g. Windows-only code audited on Linux) are left out of the
// package-pattern tools and reported in a note, so the rest of the module
// is still checked. Findings located in vendor, testdata, or hidden
// folders are dropped whatever the tool that reported them, vendor ones
// only unless opts.IncludeVendor is set. Findings from nilaway, shadow and
// deadcode then pass through applyNolint, which honors versioned //nolint
// comments.
func Run(ctx context.Context, dir string, tools []Tool, opts Options) ([]Issue, []string) {
	pkgs, pkgDirs, broken := listPackages(ctx, dir)
	if len(pkgs) == 0 && len(broken) == 0 {
		return nil, []string{"no Go packages; code checks skipped"}
	}
	var notes []string
	if len(broken) > 0 {
		notes = append(notes, fmt.Sprintf("%d of %d packages do not build on this platform; skipped: %s",
			len(broken), len(broken)+len(pkgs), strings.Join(broken, ", ")))
	}
	if len(pkgs) == 0 {
		return nil, append(notes, "no packages build on this platform; code checks skipped")
	}
	var issues []Issue
	versions := map[string]string{}
	for _, tool := range tools {
		args, note := resolveTool(dir, tool, pkgs, len(broken) > 0)
		if len(args) == 0 {
			if note != "" {
				notes = append(notes, note)
			}
			continue
		}
		tool.Args = args
		if suppressible[tool.Name] {
			versions[tool.Name] = toolVersion(args[0])
		}
		issues = append(issues, runTool(ctx, dir, tool, opts.IncludeVendor)...)
	}
	return applyNolint(dir, dropSkipped(dir, issues, opts.IncludeVendor), pkgDirs, versions), notes
}

// resolveTool finalizes a tool's argv for dir. Empty args means the tool
// is skipped, with note saying why (an empty note means the Resolve hook
// declined silently).
func resolveTool(dir string, tool Tool, pkgs []string, expand bool) (args []string, note string) {
	args = tool.Args
	if tool.Resolve != nil {
		args, note = tool.Resolve(dir)
		if len(args) == 0 {
			return nil, note
		}
	}
	if _, err := exec.LookPath(args[0]); err != nil {
		return nil, tool.Name + " not installed; skipped"
	}
	if expand {
		args = expandPattern(args, pkgs)
	}
	return args, ""
}

// expandPattern swaps the ./... pattern in a tool's argv for the explicit
// list of buildable packages, so tools never trip over packages that
// cannot compile on this platform. Tools without the pattern (gofmt works
// on files, not packages) are left alone.
func expandPattern(args, pkgs []string) []string {
	var out []string
	for _, arg := range args {
		if arg == "./..." {
			out = append(out, pkgs...)
			continue
		}
		out = append(out, arg)
	}
	return out
}

func runTool(ctx context.Context, dir string, tool Tool, includeVendor bool) []Issue {
	cmd := exec.CommandContext(ctx, tool.Args[0], tool.Args[1:]...) // #nosec G204 -- argv comes from the fixed tool table above
	cmd.Dir = dir
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	exitCode := 0
	if err := cmd.Run(); err != nil {
		var exitErr *exec.ExitError
		if !errors.As(err, &exitErr) {
			return []Issue{{Tool: tool.Name, Detail: "could not run: " + err.Error(), Level: LevelWarning}}
		}
		exitCode = exitErr.ExitCode()
	}
	return atLevel(tool.parse(dir, stdout.Bytes(), stderr.Bytes(), exitCode, includeVendor), tool.level())
}

// parse reduces one run's output to issues with whichever parser the tool
// declares.
func (t Tool) parse(dir string, stdout, stderr []byte, exitCode int, includeVendor bool) []Issue {
	if t.ParseFiles != nil {
		return t.ParseFiles(dir, stdout, stderr, exitCode, includeVendor)
	}
	return t.Parse(dir, stdout, stderr, exitCode)
}

// level is the tool's reporting level, defaulting to Warning so a tool
// added without one is never quietly demoted below a real defect.
func (t Tool) level() Level {
	if t.Level == "" {
		return LevelWarning
	}
	return t.Level
}

// atLevel stamps the tool's level onto every issue its parser left
// unset, so a parser only has to say so when one of its findings belongs
// somewhere other than its tool's usual level.
func atLevel(issues []Issue, level Level) []Issue {
	for i := range issues {
		if issues[i].Level == "" {
			issues[i].Level = level
		}
	}
	return issues
}

// listPackages splits the project's packages into those that compile on
// this platform (pkgs) and those that cannot (broken), such as
// Windows-only code audited on Linux. Both lists empty means a
// module-only directory (e.g. a Hugo theme with a bare go.mod) with
// nothing for the code checks to run on.
//
// -export forces a real compile into the build cache (nothing is written
// to the project), so this catches type errors like Windows-only syscall
// fields, which a plain load would miss: Export stays empty for any
// package that fails to build. -e keeps the exit code 0 so one broken
// package cannot hide the rest. A package with only _test.go files (an
// acceptance suite, say) has no export data either, but it is not
// broken: the tools load its tests, so it counts as buildable. dirs holds
// the source directory of each buildable package, in the order of pkgs.
func listPackages(ctx context.Context, dir string) (pkgs, dirs, broken []string) {
	cmd := exec.CommandContext(ctx, "go", "list", "-e", "-export", "-f", listTemplate, "./...")
	cmd.Dir = dir
	out, err := cmd.Output()
	if err != nil {
		return nil, nil, nil
	}
	for _, line := range strings.Split(string(out), "\n") {
		fields := strings.SplitN(line, " ", 3)
		if len(fields) != 3 {
			continue
		}
		if fields[1] == "broken" {
			broken = append(broken, fields[0])
		} else {
			pkgs = append(pkgs, fields[0])
			dirs = append(dirs, fields[2])
		}
	}
	return pkgs, dirs, broken
}

// listTemplate prints "<import path> ok|broken <dir>"; the directory comes
// last because it may contain spaces.
const listTemplate = "{{.ImportPath}} " +
	"{{if .Export}}ok{{else if and (not .GoFiles) (not .CgoFiles) (or .TestGoFiles .XTestGoFiles)}}ok{{else}}broken{{end}}" +
	" {{.Dir}}"

// outputLines merges and splits both output streams into trimmed lines.
func outputLines(stdout, stderr []byte) []string {
	var lines []string
	for _, raw := range [][]byte{stdout, stderr} {
		for _, line := range strings.Split(string(raw), "\n") {
			if line = strings.TrimSpace(line); line != "" {
				lines = append(lines, line)
			}
		}
	}
	return lines
}

func firstNonEmptyLine(streams ...[]byte) string {
	for _, s := range streams {
		if lines := outputLines(s, nil); len(lines) > 0 {
			return lines[0]
		}
	}
	return "failed with no output"
}

// keepDiagnostic filters out compile-progress and package-header lines,
// leaving the file:line diagnostics the user needs to see.
func keepDiagnostic(line string) bool {
	return line != "" && !strings.HasPrefix(line, "#") && !strings.HasPrefix(line, "go: downloading")
}

// lineParser builds a parser for tools that print one diagnostic per
// line. When evenOnSuccess is false, a zero exit code means no issues.
func lineParser(tool string, evenOnSuccess bool) func(string, []byte, []byte, int) []Issue {
	return func(_ string, stdout, stderr []byte, exitCode int) []Issue {
		if exitCode == 0 && !evenOnSuccess {
			return nil
		}
		var issues []Issue
		for _, line := range outputLines(stdout, stderr) {
			if keepDiagnostic(line) {
				issues = append(issues, Issue{Tool: tool, Detail: line})
			}
		}
		if len(issues) == 0 && exitCode != 0 {
			issues = append(issues, Issue{Tool: tool, Detail: firstNonEmptyLine(stderr, stdout)})
		}
		return issues
	}
}

// parseNilaway folds each nilaway diagnostic into one issue. A diagnostic
// is a file:line head followed by indented lines tracing where the nil
// came from, and sometimes a "(Same nil source ...)" line listing other
// places the same nil reaches; both are kept, joined onto the head,
// because they are what makes the finding checkable.
func parseNilaway(_ string, stdout, stderr []byte, exitCode int) []Issue {
	if exitCode == 0 {
		return nil
	}
	var issues []Issue
	for _, line := range strings.Split(string(stdout)+"\n"+string(stderr), "\n") {
		trimmed := strings.TrimSpace(line)
		if trimmed == "" {
			continue
		}
		continuation := line[0] == ' ' || line[0] == '\t' || strings.HasPrefix(line, "(Same nil source")
		if continuation && len(issues) > 0 {
			issues[len(issues)-1].Detail += " " + trimmed
			continue
		}
		if keepDiagnostic(trimmed) {
			issues = append(issues, Issue{Tool: "nilaway", Detail: trimmed})
		}
	}
	if len(issues) == 0 {
		issues = append(issues, Issue{Tool: "nilaway", Detail: firstNonEmptyLine(stderr, stdout)})
	}
	return issues
}

// parseDeadcode reports each unreachable function. deadcode exits 0 even
// when it finds some, and fails with "no main packages" on a library-only
// module, which has nothing for it to check rather than a problem.
func parseDeadcode(dir string, stdout, stderr []byte, exitCode int) []Issue {
	if exitCode != 0 && strings.Contains(string(stderr), "no main packages") {
		return nil
	}
	return lineParser("deadcode", true)(dir, stdout, stderr, exitCode)
}

// parseStaticcheck splits staticcheck's output by the check that
// produced each line. Its SA checks find bugs — a nil dereference, a
// value that is never used, a printf format that cannot match its
// arguments — so they report as warnings. The simplification (S1),
// style (ST1), quickfix (QF), and unused-code (U) checks are advice, so
// they report as issues. A line whose check code cannot be read keeps
// the tool's own level, so an unrecognized diagnostic is never demoted.
func parseStaticcheck(dir string, stdout, stderr []byte, exitCode int) []Issue {
	issues := lineParser("staticcheck", false)(dir, stdout, stderr, exitCode)
	for i, is := range issues {
		switch code := trailingCheckCode(is.Detail); {
		case code == "":
		case strings.HasPrefix(code, "SA"):
			issues[i].Level = LevelWarning
		default:
			issues[i].Level = LevelIssue
		}
	}
	return issues
}

// trailingCheckCode returns the check code a staticcheck diagnostic ends
// with — "main.go:10:2: this value is never used (SA4006)" gives
// "SA4006" — or "" when the line ends in something else.
func trailingCheckCode(detail string) string {
	if !strings.HasSuffix(detail, ")") {
		return ""
	}
	open := strings.LastIndexByte(detail, '(')
	if open < 0 {
		return ""
	}
	code := detail[open+1 : len(detail)-1]
	letters := 0
	for letters < len(code) && code[letters] >= 'A' && code[letters] <= 'Z' {
		letters++
	}
	digits := code[letters:]
	if letters == 0 || digits == "" {
		return ""
	}
	for i := range digits {
		if digits[i] < '0' || digits[i] > '9' {
			return ""
		}
	}
	return code
}

// parseGofmt turns `gofmt -l .` output (one unformatted file per line)
// into issues, skipping vendored, testdata, and hidden paths. Vendored
// files are kept when includeVendor is set.
func parseGofmt(_ string, stdout, _ []byte, _ int, includeVendor bool) []Issue {
	var issues []Issue
	for _, line := range outputLines(stdout, nil) {
		if skipPath(line, includeVendor) {
			continue
		}
		issues = append(issues, Issue{Tool: "gofmt", Detail: "file needs gofmt: " + line})
	}
	return issues
}

// parseGofix reduces `go fix -diff` output — a patch of suggested
// modernizations that is only ever printed, never applied — to a single
// summary line, so available fixes are visible without a wall of diff
// hunks drowning the real findings. Exit 0 means nothing to fix; a
// non-zero exit with no diff headers is a real failure (e.g. the module
// does not build), reported as-is. Vendored files count toward the summary
// only when includeVendor is set.
func parseGofix(dir string, stdout, stderr []byte, exitCode int, includeVendor bool) []Issue {
	if exitCode == 0 {
		return nil
	}
	seen := map[string]bool{}
	sawDiff := false
	for _, line := range outputLines(stdout, nil) {
		name, ok := strings.CutPrefix(line, "--- ")
		if !ok || !strings.HasSuffix(name, " (old)") {
			continue
		}
		sawDiff = true
		name = strings.TrimSuffix(name, " (old)")
		if abs, err := filepath.Abs(dir); err == nil {
			if rel, err := filepath.Rel(abs, name); err == nil {
				name = rel
			}
		}
		if !skipPath(name, includeVendor) {
			seen[name] = true
		}
	}
	if len(seen) == 0 {
		if sawDiff {
			return nil // every suggested fix was in vendored or generated paths
		}
		return []Issue{{Tool: "gofix", Detail: firstNonEmptyLine(stderr, stdout)}}
	}
	return []Issue{{Tool: "gofix", Detail: fmt.Sprintf("modernizations available in %d file(s) — preview with 'go fix -diff ./...' (never auto-applied)", len(seen))}}
}

// skipPath reports whether p lies in a folder the code checks leave out:
// testdata, a hidden folder, or vendor unless includeVendor is set. p is
// relative to the project, so a leading ".." (the vendor folder a
// workspace shares sits above its members) is not a hidden folder.
func skipPath(p string, includeVendor bool) bool {
	for _, seg := range strings.Split(filepath.ToSlash(p), "/") {
		if seg == "testdata" || (seg == "vendor" && !includeVendor) {
			return true
		}
		if seg != "." && seg != ".." && strings.HasPrefix(seg, ".") {
			return true
		}
	}
	return false
}

// dropSkipped removes the findings located in a folder skipPath leaves
// out. A finding with no file position (a failing test, a vulnerability, a
// tool that could not run) is always kept.
func dropSkipped(dir string, issues []Issue, includeVendor bool) []Issue {
	roots := projectRoots(dir)
	kept := make([]Issue, 0, len(issues))
	for _, is := range issues {
		if file, ok := issueFile(roots[0], is); ok && skipPath(pathInProject(roots, file), includeVendor) {
			continue
		}
		kept = append(kept, is)
	}
	return kept
}

// projectRoots returns the absolute project directory and, when it is
// reached through a symlink, its resolved form as well: tools print
// either one.
func projectRoots(dir string) []string {
	if abs, err := filepath.Abs(dir); err == nil {
		dir = abs
	}
	roots := []string{dir}
	if resolved, err := filepath.EvalSymlinks(dir); err == nil && resolved != dir {
		roots = append(roots, resolved)
	}
	return roots
}

// issueFile returns the absolute path of the file a finding is in.
func issueFile(dir string, is Issue) (file string, ok bool) {
	if is.file == "" {
		file, _, ok = findingPos(dir, is.Detail)
		return file, ok
	}
	if filepath.IsAbs(is.file) {
		return filepath.Clean(is.file), true
	}
	return filepath.Join(dir, is.file), true
}

// pathInProject returns file relative to the project root that contains
// it. A file outside every root (a vendor folder shared by a workspace)
// comes back relative to the first, starting with "..".
func pathInProject(roots []string, file string) string {
	outside := file
	for i, root := range roots {
		rel, err := filepath.Rel(root, file)
		if err != nil {
			continue
		}
		if rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
			return rel
		}
		if i == 0 {
			outside = rel
		}
	}
	return outside
}

// parseGoTest keeps only failure lines from `go test` output.
func parseGoTest(_ string, stdout, stderr []byte, exitCode int) []Issue {
	if exitCode == 0 {
		return nil
	}
	var issues []Issue
	for _, line := range outputLines(stdout, stderr) {
		if line == "FAIL" {
			continue
		}
		if strings.HasPrefix(line, "--- FAIL") || strings.HasPrefix(line, "FAIL") ||
			strings.Contains(line, "[build failed]") || strings.Contains(line, "DATA RACE") {
			issues = append(issues, Issue{Tool: "test", Detail: line})
		}
	}
	if len(issues) == 0 {
		issues = append(issues, Issue{Tool: "test", Detail: firstNonEmptyLine(stderr, stdout)})
	}
	return issues
}
