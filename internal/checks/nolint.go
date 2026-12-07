package checks

import (
	"bufio"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
)

// suppressible lists the checks whose findings a //nolint comment can
// hide. They produce known false positives and have no ignore comment of
// their own when run standalone. Every other check, the security scanners
// above all, must be fixed or use its own documented mechanism.
var suppressible = map[string]bool{"nilaway": true, "shadow": true, "deadcode": true}

const nolintPrefix = "//nolint:"

// directive is one check named in a //nolint:<check>@<version> // <reason>
// comment.
type directive struct {
	check, version, reason string
}

// parseNolint returns the suppressible checks named by a //nolint comment
// on line, or nil when the line has none. Text inside string literals is
// never a directive.
func parseNolint(line string) []directive {
	start := commentStart(line)
	if start < 0 || !strings.HasPrefix(line[start:], nolintPrefix) {
		return nil
	}
	spec, reason, _ := strings.Cut(line[start+len(nolintPrefix):], "//")
	reason = strings.TrimSpace(reason)
	var out []directive
	for _, entry := range strings.Split(strings.TrimSpace(spec), ",") {
		check, version, _ := strings.Cut(strings.TrimSpace(entry), "@")
		if suppressible[check] {
			out = append(out, directive{check: check, version: version, reason: reason})
		}
	}
	return out
}

// commentStart returns the index of the first // that is outside a
// string or rune literal, or -1.
func commentStart(line string) int {
	var quote byte
	for i := 0; i < len(line); i++ {
		c := line[i]
		switch {
		case quote == 0 && (c == '"' || c == '\'' || c == '`'):
			quote = c
		case quote == 0 && c == '/' && i+1 < len(line) && line[i+1] == '/':
			return i
		case quote != 0 && quote != '`' && c == '\\':
			i++
		case c == quote:
			quote = 0
		}
	}
	return -1
}

// toolVersion reads the main module version built into an installed
// tool binary, or "" when it cannot be read.
func toolVersion(binary string) string {
	path, err := exec.LookPath(binary)
	if err != nil {
		return ""
	}
	out, err := exec.Command("go", "version", "-m", path).Output() // #nosec G204 -- path is a fixed tool name resolved on PATH
	if err != nil {
		return ""
	}
	return parseModVersion(out)
}

// parseModVersion picks the version off the "mod" line of `go version -m`
// output. A local (devel) build has no version to compare against.
func parseModVersion(out []byte) string {
	for _, line := range strings.Split(string(out), "\n") {
		fields := strings.Fields(line)
		if len(fields) >= 3 && fields[0] == "mod" && fields[2] != "(devel)" {
			return fields[2]
		}
	}
	return ""
}

// findingPos reads the file:line head of a finding. Relative paths
// (deadcode prints them) are relative to the module directory.
func findingPos(dir, detail string) (file string, line int, ok bool) {
	end := strings.Index(detail, ".go:")
	if end < 0 {
		return "", 0, false
	}
	file = detail[:end+len(".go")]
	digits, _, _ := strings.Cut(detail[end+len(".go:"):], ":")
	line, err := strconv.Atoi(digits)
	if err != nil {
		return "", 0, false
	}
	if !filepath.IsAbs(file) {
		file = filepath.Join(dir, file)
	}
	return filepath.Clean(file), line, true
}

type lineKey struct {
	file string
	line int
}

// placed is a directive with the line its comment is on and whether a
// finding of its check was on that line.
type placed struct {
	directive
	at   int
	used bool
}

// applyNolint drops findings hidden by a valid //nolint comment, notes
// why a comment that was present did not hide its finding, and reports
// comments that hide nothing. versions holds the installed version of
// each suppressible check that ran ("" when unreadable); comments are
// read from the .go files in pkgDirs, the packages the checks covered.
func applyNolint(dir string, issues []Issue, pkgDirs []string, versions map[string]string) []Issue {
	if abs, err := filepath.Abs(dir); err == nil {
		dir = abs
	}
	comments := scanNolint(pkgDirs, versions)
	var out []Issue
	for _, is := range issues {
		if keep, note := judge(dir, is, comments, versions); keep {
			if note != "" {
				is.Detail += " (" + note + ")"
			}
			out = append(out, is)
		}
	}
	return append(out, staleNolint(dir, comments)...)
}

// judge decides one finding: keep it, and if a comment was present but
// not honored, say why.
func judge(dir string, is Issue, comments map[lineKey][]*placed, versions map[string]string) (keep bool, note string) {
	installed, ran := versions[is.Tool]
	if !suppressible[is.Tool] || !ran {
		return true, ""
	}
	file, line, ok := findingPos(dir, is.Detail)
	if !ok {
		return true, ""
	}
	var d *placed
	for _, p := range comments[lineKey{file, line}] {
		if p.check == is.Tool {
			p.used = true
			if d == nil {
				d = p
			}
		}
	}
	if d == nil {
		return true, ""
	}
	return explain(d.directive, installed)
}

// explain applies the rules for a comment that names the finding's
// check: a reason and the installed version are both required.
func explain(d directive, installed string) (keep bool, note string) {
	switch {
	case d.reason == "":
		return true, "nolint ignored: no reason given"
	case installed == "":
		return true, "nolint ignored: cannot read the installed " + d.check + " version"
	case d.version == "":
		return true, "nolint ignored: no tool version; use " + d.check + "@" + installed
	case d.version != installed:
		return true, fmt.Sprintf("nolint written for %s@%s, installed %s: review and update the version", d.check, d.version, installed)
	}
	return false, ""
}

// scanNolint collects the //nolint comments for checks that ran, keyed by
// the line each one applies to: its own line, or the next line when the
// comment stands alone.
func scanNolint(pkgDirs []string, versions map[string]string) map[lineKey][]*placed {
	comments := map[lineKey][]*placed{}
	for _, pkgDir := range pkgDirs {
		files, _ := filepath.Glob(filepath.Join(pkgDir, "*.go")) // the pattern is fixed and valid, so err is always nil
		for _, file := range files {
			scanFile(filepath.Clean(file), versions, comments)
		}
	}
	return comments
}

func scanFile(file string, versions map[string]string, comments map[lineKey][]*placed) {
	f, err := os.Open(file) // #nosec G304 -- file is a .go file in a package the checks covered
	if err != nil {
		return
	}
	defer func() { _ = f.Close() }() // read-only file, a close error loses nothing
	sc := bufio.NewScanner(f)
	sc.Buffer(nil, 1<<20)
	for n := 1; sc.Scan(); n++ {
		target := n
		if strings.HasPrefix(strings.TrimSpace(sc.Text()), nolintPrefix) {
			target = n + 1
		}
		for _, d := range parseNolint(sc.Text()) {
			if _, ran := versions[d.check]; ran {
				key := lineKey{file, target}
				comments[key] = append(comments[key], &placed{directive: d, at: n})
			}
		}
	}
}

// staleNolint reports each comment that hid no finding, so ignores cannot
// pile up and later cover a new problem.
func staleNolint(dir string, comments map[lineKey][]*placed) []Issue {
	keys := make([]lineKey, 0, len(comments))
	for k := range comments {
		keys = append(keys, k)
	}
	sort.Slice(keys, func(i, j int) bool {
		if keys[i].file != keys[j].file {
			return keys[i].file < keys[j].file
		}
		return keys[i].line < keys[j].line
	})
	var out []Issue
	for _, k := range keys {
		for _, p := range comments[k] {
			if p.used {
				continue
			}
			out = append(out, Issue{Tool: p.check, Level: LevelWarning,
				Detail: fmt.Sprintf("%s:%d: nolint:%s hides nothing; remove it", relPath(dir, k.file), p.at, p.check)})
		}
	}
	return out
}

func relPath(dir, file string) string {
	if rel, err := filepath.Rel(dir, file); err == nil {
		return rel
	}
	return file
}
