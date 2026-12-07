package checks

import (
	"context"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func TestParseGofmt(t *testing.T) {
	out := []byte("main.go\ncmd/tool/util.go\nvendor/dep/x.go\n.hidden/y.go\ntestdata/z.go\n")
	issues := parseGofmt("/proj", out, nil, 0)
	if len(issues) != 2 {
		t.Fatalf("issues = %+v, want 2 (vendor/hidden/testdata skipped)", issues)
	}
	if !strings.Contains(issues[0].Detail, "main.go") {
		t.Errorf("first issue = %+v", issues[0])
	}
}

func TestParseGofix(t *testing.T) {
	diff := []byte(`--- /proj/main.go (old)
+++ /proj/main.go (new)
@@ -2,3 +2,3 @@
-func echo(v interface{}) interface{} { return v }
+func echo(v any) any { return v }
--- /proj/main.go (old)
+++ /proj/main.go (new)
@@ -8,3 +8,3 @@
-	var x interface{} = 1
+	var x any = 1
--- /proj/sub/util.go (old)
+++ /proj/sub/util.go (new)
@@ -1,1 +1,1 @@
-old
+new
--- /proj/vendor/dep/x.go (old)
+++ /proj/vendor/dep/x.go (new)
@@ -1,1 +1,1 @@
-old
+new
`)
	issues := parseGofix("/proj", diff, nil, 1)
	if len(issues) != 1 {
		t.Fatalf("issues = %+v, want one summary line", issues)
	}
	if !strings.Contains(issues[0].Detail, "2 file(s)") {
		t.Errorf("detail = %q, want a 2-file summary (main.go deduped, vendor skipped)", issues[0].Detail)
	}
	if strings.Contains(issues[0].Detail, "interface{}") {
		t.Errorf("detail = %q, diff hunks must not leak into the report", issues[0].Detail)
	}

	if issues := parseGofix("/proj", nil, nil, 0); issues != nil {
		t.Errorf("exit 0 should mean no issues, got %+v", issues)
	}
	vendorOnly := []byte("--- /proj/vendor/dep/x.go (old)\n+++ /proj/vendor/dep/x.go (new)\n@@ -1,1 +1,1 @@\n-old\n+new\n")
	if issues := parseGofix("/proj", vendorOnly, nil, 1); issues != nil {
		t.Errorf("vendor-only diff should be silent, got %+v", issues)
	}
	broken := parseGofix("/proj", nil, []byte("go: cannot find module\n"), 1)
	if len(broken) != 1 || broken[0].Detail != "go: cannot find module" {
		t.Errorf("failure without a diff should surface the error, got %+v", broken)
	}
}

// TestRunGofix exercises the real `go fix -diff` path against a fixture
// with a known modernization (interface{} -> any) and proves the audit
// only reports — the source file must be byte-identical afterwards.
func TestRunGofix(t *testing.T) {
	if !gofixSupportsDiff() {
		t.Skip("installed go toolchain has no `go fix -diff` (needs Go 1.26+)")
	}
	dir := t.TempDir()
	src := "package fixture\n\nfunc Echo(v interface{}) interface{} { return v }\n"
	for name, content := range map[string]string{
		"go.mod":  "module example.test/fixture\n\ngo 1.26\n",
		"main.go": src,
	} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	tools := []Tool{{Name: "gofix", Resolve: gofixArgs, Parse: parseGofix}}
	issues, notes := Run(context.Background(), dir, tools)
	if len(notes) != 0 {
		t.Errorf("unexpected notes: %v", notes)
	}
	if len(issues) != 1 || issues[0].Tool != "gofix" || !strings.Contains(issues[0].Detail, "1 file(s)") {
		t.Fatalf("issues = %+v, want one gofix summary naming 1 file", issues)
	}
	after, err := os.ReadFile(filepath.Join(dir, "main.go")) // #nosec G304 -- test-owned temp dir
	if err != nil {
		t.Fatal(err)
	}
	if string(after) != src {
		t.Fatal("go fix modified the source file; the audit must never rewrite code")
	}
}

func TestLineParserGatesOnExitCode(t *testing.T) {
	parse := lineParser("staticcheck", false)
	if issues := parse("/proj", []byte("noise on success\n"), nil, 0); issues != nil {
		t.Errorf("exit 0 should mean no issues, got %+v", issues)
	}
	issues := parse("/proj", []byte("main.go:10:2: unused variable (U1000)\n# github.com/x/y\n"), nil, 1)
	if len(issues) != 1 || issues[0].Detail != "main.go:10:2: unused variable (U1000)" {
		t.Errorf("issues = %+v", issues)
	}
}

// TestParseStaticcheckSplitsByCheckCode pins the split: the SA bug
// checks are warnings, the style and simplification checks are issues,
// and anything unrecognized is left for the tool's own level.
func TestParseStaticcheckSplitsByCheckCode(t *testing.T) {
	out := []byte(`main.go:10:2: this value of err is never used (SA4006)
main.go:12:2: should use time.Since instead (S1012)
main.go:14:1: error strings should not be capitalized (ST1005)
main.go:16:1: func unusedHelper is unused (U1000)
main.go:18:1: could apply De Morgan's law (QF1001)
main.go:20:1: something new and unlabeled
`)
	issues := parseStaticcheck("/proj", out, nil, 1)
	want := []Level{LevelWarning, LevelIssue, LevelIssue, LevelIssue, LevelIssue, ""}
	if len(issues) != len(want) {
		t.Fatalf("issues = %+v, want %d", issues, len(want))
	}
	for i, w := range want {
		if issues[i].Level != w {
			t.Errorf("%q level = %q, want %q", issues[i].Detail, issues[i].Level, w)
		}
	}
}

func TestTrailingCheckCode(t *testing.T) {
	cases := map[string]string{
		"main.go:1:1: msg (SA4006)":       "SA4006",
		"main.go:1:1: msg (U1000)":        "U1000",
		"main.go:1:1: msg (see the docs)": "",
		"main.go:1:1: msg (SA4006) trail": "",
		"main.go:1:1: msg":                "",
		"main.go:1:1: msg ()":             "",
		"main.go:1:1: msg (1000)":         "",
		"main.go:1:1: msg (SA)":           "",
	}
	for detail, want := range cases {
		if got := trailingCheckCode(detail); got != want {
			t.Errorf("trailingCheckCode(%q) = %q, want %q", detail, got, want)
		}
	}
}

func TestLineParserEvenOnSuccess(t *testing.T) {
	parse := lineParser("revive", true)
	issues := parse("/proj", []byte("main.go:5:1: exported function X should have comment\n"), nil, 0)
	if len(issues) != 1 {
		t.Fatalf("revive warnings print with exit 0 and must still be reported: %+v", issues)
	}
}

func TestParseGosec(t *testing.T) {
	out := []byte(`{"Issues":[{"severity":"MEDIUM","rule_id":"G304","details":"Potential file inclusion via variable","file":"/proj/cmd/main.go","line":"42"}]}`)
	issues := parseGosec("/proj", out, nil, 1)
	if len(issues) != 1 {
		t.Fatalf("issues = %+v", issues)
	}
	want := "G304 (MEDIUM): Potential file inclusion via variable [cmd/main.go:42]"
	if issues[0].Detail != want {
		t.Errorf("detail = %q, want %q", issues[0].Detail, want)
	}
	if issues[0].Level != "" {
		t.Errorf("level = %q, want it left for the tool table to stamp", issues[0].Level)
	}
	// A gosec that could not run is a broken check, not a security
	// finding, so that line sets its own level.
	if broken := parseGosec("/proj", []byte("not json"), []byte("gosec: boom"), 1); len(broken) != 1 || broken[0].Level != LevelWarning {
		t.Errorf("failed gosec run = %+v, want one warning", broken)
	}
	if issues := parseGosec("/proj", []byte(`{"Issues":[]}`), nil, 0); len(issues) != 0 {
		t.Errorf("clean gosec run produced issues: %+v", issues)
	}
}

func TestParseGovulncheck(t *testing.T) {
	stream := `{"config":{"protocol_version":"v1.0.0"}}
{"progress":{"message":"Scanning..."}}
{"osv":{"id":"GO-2026-5856","summary":"Encrypted Client Hello privacy leak in crypto/tls"}}
{"osv":{"id":"GO-2024-9999","summary":"Unreached vulnerability"}}
{"finding":{"osv":"GO-2026-5856","fixed_version":"go1.26.5","trace":[{"module":"stdlib","version":"go1.26.4"}]}}
{"finding":{"osv":"GO-2026-5856","fixed_version":"go1.26.5","trace":[{"module":"stdlib","version":"go1.26.4","function":"Conn.Read"}]}}
{"finding":{"osv":"GO-2024-9999","trace":[{"module":"github.com/dep/x","version":"v1.0.0"}]}}
`
	issues := parseGovulncheck("/proj", []byte(stream), nil, 3)
	if len(issues) != 1 {
		t.Fatalf("issues = %+v, want only the called vulnerability", issues)
	}
	for _, want := range []string{"GO-2026-5856", "crypto/tls", "stdlib@go1.26.4", "fixed in go1.26.5"} {
		if !strings.Contains(issues[0].Detail, want) {
			t.Errorf("detail missing %q: %s", want, issues[0].Detail)
		}
	}
	if issues[0].Level != "" {
		t.Errorf("level = %q, want it left for the tool table to stamp", issues[0].Level)
	}
}

// TestDefaultToolLevels pins how each tool's findings are reported:
// security scanners at SECURITY, the correctness tools at WARNING, and
// the best-effort advice at ISSUE.
func TestDefaultToolLevels(t *testing.T) {
	want := map[string]Level{
		"gofmt":       LevelWarning,
		"vet":         LevelWarning,
		"gofix":       LevelIssue,
		"staticcheck": LevelWarning,
		"errcheck":    LevelWarning,
		"nilaway":     LevelWarning,
		"shadow":      LevelWarning,
		"deadcode":    LevelWarning,
		"revive":      LevelIssue,
		"gosec":       LevelSecurity,
		"govulncheck": LevelSecurity,
		"test":        LevelWarning,
	}
	tools := DefaultTools()
	if len(tools) != len(want) {
		t.Errorf("tool count = %d, want %d: a new tool needs a level here", len(tools), len(want))
	}
	for _, tool := range tools {
		if tool.Level != want[tool.Name] {
			t.Errorf("%s level = %q, want %q", tool.Name, tool.Level, want[tool.Name])
		}
	}
}

func defaultTool(t *testing.T, name string) Tool {
	t.Helper()
	for _, tool := range DefaultTools() {
		if tool.Name == name {
			return tool
		}
	}
	t.Fatalf("no default tool named %q", name)
	return Tool{}
}

// TestParseNilawayFoldsContinuationLines checks that each nilaway
// diagnostic, which spans an indented trace of where the nil came from,
// is one issue rather than one per line.
func TestParseNilawayFoldsContinuationLines(t *testing.T) {
	out := []byte("/proj/main.go:26:14: Potential nil panic detected. Observed nil flow from source to dereference point: \n" +
		"\t- proj/main.go:14:9: literal `nil` returned from `find()` in position 0\n" +
		"\t- proj/main.go:26:14: result 0 of `find()` accessed field `n` via the assignment(s):\n" +
		"\t\t- `find(...)` to `t` at proj/main.go:25:2\n" +
		"(Same nil source could also cause potential nil panic(s) at 1 other place(s): \"proj/main.go:30:2\".)\n" +
		"/proj/other.go:5:2: Potential nil panic detected. Observed nil flow from source to dereference point: \n" +
		"\t- proj/other.go:3:9: unassigned variable `p` dereferenced\n")
	issues := defaultTool(t, "nilaway").Parse("/proj", nil, out, 3)
	if len(issues) != 2 {
		t.Fatalf("issues = %+v, want 2", issues)
	}
	want := "/proj/main.go:26:14: Potential nil panic detected. Observed nil flow from source to dereference point: " +
		"- proj/main.go:14:9: literal `nil` returned from `find()` in position 0 " +
		"- proj/main.go:26:14: result 0 of `find()` accessed field `n` via the assignment(s): " +
		"- `find(...)` to `t` at proj/main.go:25:2 " +
		"(Same nil source could also cause potential nil panic(s) at 1 other place(s): \"proj/main.go:30:2\".)"
	if issues[0].Detail != want {
		t.Errorf("detail = %q\nwant     %q", issues[0].Detail, want)
	}
	if issues := defaultTool(t, "nilaway").Parse("/proj", nil, nil, 0); len(issues) != 0 {
		t.Errorf("clean nilaway run produced issues: %+v", issues)
	}
	if broken := defaultTool(t, "nilaway").Parse("/proj", nil, []byte("nilaway: boom\n"), 1); len(broken) != 1 {
		t.Errorf("failed nilaway run = %+v, want one issue", broken)
	}
}

func TestShadowReportsEachDiagnostic(t *testing.T) {
	out := []byte("/proj/main.go:29:3: declaration of \"x\" shadows declaration at line 27\n" +
		"/proj/main.go:40:3: declaration of \"err\" shadows declaration at line 35\n")
	parse := defaultTool(t, "shadow").Parse
	if issues := parse("/proj", nil, out, 3); len(issues) != 2 {
		t.Errorf("issues = %+v, want 2", issues)
	}
	if issues := parse("/proj", nil, nil, 0); len(issues) != 0 {
		t.Errorf("clean shadow run produced issues: %+v", issues)
	}
}

// TestParseDeadcode pins deadcode's quirks: it exits 0 even when it
// reports unreachable functions, and a module with no main package has
// nothing for it to check, which is not a failure.
func TestParseDeadcode(t *testing.T) {
	parse := defaultTool(t, "deadcode").Parse
	out := []byte("main.go:22:6: unreachable func: unused\nlib/x.go:3:6: unreachable func: helper\n")
	if issues := parse("/proj", out, nil, 0); len(issues) != 2 {
		t.Errorf("issues = %+v, want 2", issues)
	}
	if issues := parse("/proj", nil, []byte("deadcode: no main packages\n"), 1); len(issues) != 0 {
		t.Errorf("library-only module produced issues: %+v", issues)
	}
	if broken := parse("/proj", nil, []byte("deadcode: boom\n"), 1); len(broken) != 1 {
		t.Errorf("failed deadcode run = %+v, want one issue", broken)
	}
}

// TestAtLevelKeepsExplicitLevel checks the stamping rule: a parser that
// set a level keeps it, everything else takes the tool's.
func TestAtLevelKeepsExplicitLevel(t *testing.T) {
	issues := atLevel([]Issue{{Tool: "gosec"}, {Tool: "gosec", Level: LevelWarning}}, LevelSecurity)
	if issues[0].Level != LevelSecurity || issues[1].Level != LevelWarning {
		t.Errorf("levels = %q, %q; want security, warning", issues[0].Level, issues[1].Level)
	}
}

func TestParseGoTest(t *testing.T) {
	out := []byte(`=== RUN   TestFoo
--- FAIL: TestFoo (0.01s)
    foo_test.go:12: got 1, want 2
FAIL
FAIL	github.com/x/y/pkg	0.123s
ok  	github.com/x/y/other	0.045s
`)
	issues := parseGoTest("/proj", out, nil, 1)
	if len(issues) != 2 {
		t.Fatalf("issues = %+v, want --- FAIL line and FAIL pkg line", issues)
	}
	if issues := parseGoTest("/proj", []byte("ok  \tgithub.com/x/y\t0.1s\n"), nil, 0); len(issues) != 0 {
		t.Errorf("passing tests produced issues: %+v", issues)
	}
}

// TestRunGofmtAndVet exercises the real execution path with the two tools
// that ship with Go itself, against a fixture with a known formatting
// problem.
func TestRunGofmtAndVet(t *testing.T) {
	dir := t.TempDir()
	write := func(name, content string) {
		t.Helper()
		if err := os.WriteFile(filepath.Join(dir, name), []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	write("go.mod", "module example.test/fixture\n\ngo 1.23\n")
	write("main.go", "package main\n\nfunc main()    {\n}\n") // misformatted on purpose

	tools := []Tool{
		{Name: "gofmt", Args: []string{"gofmt", "-l", "."}, Parse: parseGofmt},
		{Name: "vet", Args: []string{"go", "vet", "./..."}, Parse: lineParser("vet", false)},
	}
	issues, notes := Run(context.Background(), dir, tools)
	if len(notes) != 0 {
		t.Errorf("unexpected notes: %v", notes)
	}
	if len(issues) != 1 || issues[0].Tool != "gofmt" {
		t.Fatalf("issues = %+v, want exactly the gofmt finding", issues)
	}
}

// TestRunChecksBuildablePackagesOnly proves a package that cannot build
// on this platform is skipped with a note while the rest of the module is
// still checked: the buildable package carries a real vet error that must
// surface even though ./... as a whole cannot compile.
func TestRunChecksBuildablePackagesOnly(t *testing.T) {
	dir := t.TempDir()
	write := func(name, content string) {
		t.Helper()
		path := filepath.Join(dir, name)
		if err := os.MkdirAll(filepath.Dir(path), 0o750); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	foreign := "windows"
	if runtime.GOOS == "windows" {
		foreign = "linux"
	}
	write("go.mod", "module example.test/fixture\n\ngo 1.23\n")
	write("lib.go", "package fixture\n\nimport \"fmt\"\n\nfunc bad() string { return fmt.Sprintf(\"%d\", \"not a number\") }\n")
	// foreign fails at import loading: its sole import has no files on
	// this platform, the same shape as importing golang.org/x/sys/windows
	// when audited on Linux.
	write("platform/impl.go", "//go:build "+foreign+"\n\npackage platform\n")
	write("foreign/foreign.go", "package foreign\n\nimport _ \"example.test/fixture/platform\"\n")
	// stub loads cleanly but fails to compile: the symbol it uses exists
	// only behind the other platform's build tag, the same shape as
	// Windows-only syscall.SysProcAttr fields.
	write("stub/stub.go", "package stub\n\nfunc Name() string { return platformName }\n")
	write("stub/impl.go", "//go:build "+foreign+"\n\npackage stub\n\nconst platformName = \""+foreign+"\"\n")

	tools := []Tool{{Name: "vet", Args: []string{"go", "vet", "./..."}, Parse: lineParser("vet", false)}}
	issues, notes := Run(context.Background(), dir, tools)
	if len(notes) != 1 || !strings.Contains(notes[0], "2 of 3") ||
		!strings.Contains(notes[0], "foreign") || !strings.Contains(notes[0], "stub") {
		t.Errorf("notes = %v, want one note naming both skipped packages", notes)
	}
	if len(issues) == 0 || issues[0].Tool != "vet" {
		t.Fatalf("issues = %+v, want the vet finding from the buildable package", issues)
	}
}

func TestRunSkipsPackagelessModule(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "go.mod"), []byte("module example.test/empty\n\ngo 1.23\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	issues, notes := Run(context.Background(), dir, []Tool{{Name: "vet", Args: []string{"go", "vet", "./..."}, Parse: lineParser("vet", false)}})
	if len(issues) != 0 {
		t.Errorf("issues = %+v, want none", issues)
	}
	if len(notes) != 1 || !strings.Contains(notes[0], "no Go packages") {
		t.Errorf("notes = %v, want the no-packages note", notes)
	}
}

func writeFixture(t *testing.T, dir string, files map[string]string) {
	t.Helper()
	for name, content := range files {
		path := filepath.Join(dir, name)
		if err := os.MkdirAll(filepath.Dir(path), 0o750); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
}

// listTool runs go list on whatever package pattern Run hands it and
// records the output, so a test can see which packages a tool was given.
func listTool(got *string) Tool {
	return Tool{Name: "list", Args: []string{"go", "list", "./..."}, Parse: func(_ string, stdout, _ []byte, _ int) []Issue {
		*got = string(stdout)
		return nil
	}}
}

// TestRunTreatsTestOnlyPackageAsBuildable covers a package holding only
// _test.go files, such as an acceptance test suite. It has no export data,
// but it builds, so it must not be reported as unbuildable.
func TestRunTreatsTestOnlyPackageAsBuildable(t *testing.T) {
	dir := t.TempDir()
	writeFixture(t, dir, map[string]string{
		"go.mod":                        "module example.test/fixture\n\ngo 1.23\n",
		"lib.go":                        "package fixture\n\nfunc Name() string { return \"x\" }\n",
		"acceptance/acceptance_test.go": "package acceptance\n\nimport (\n\t\"testing\"\n\n\tfixture \"example.test/fixture\"\n)\n\nfunc TestName(t *testing.T) { _ = fixture.Name() }\n",
	})
	var got string
	_, notes := Run(context.Background(), dir, []Tool{listTool(&got)})
	if len(notes) != 0 {
		t.Errorf("notes = %v, want none", notes)
	}
	if !strings.Contains(got, "example.test/fixture/acceptance") {
		t.Errorf("tool was not given the test-only package; go list printed %q", got)
	}
}

// TestRunKeepsTestOnlyPackageWhenAnotherIsBroken checks that when a real
// unbuildable package forces the package list to be spelled out, the
// test-only package is still in it and not named in the note.
func TestRunKeepsTestOnlyPackageWhenAnotherIsBroken(t *testing.T) {
	foreign := "windows"
	if runtime.GOOS == "windows" {
		foreign = "linux"
	}
	dir := t.TempDir()
	writeFixture(t, dir, map[string]string{
		"go.mod":                        "module example.test/fixture\n\ngo 1.23\n",
		"lib.go":                        "package fixture\n\nfunc Name() string { return \"x\" }\n",
		"acceptance/acceptance_test.go": "package acceptance\n\nimport \"testing\"\n\nfunc TestNothing(t *testing.T) {}\n",
		"stub/stub.go":                  "package stub\n\nfunc Name() string { return platformName }\n",
		"stub/impl.go":                  "//go:build " + foreign + "\n\npackage stub\n\nconst platformName = \"" + foreign + "\"\n",
	})
	var got string
	_, notes := Run(context.Background(), dir, []Tool{listTool(&got)})
	if len(notes) != 1 || !strings.Contains(notes[0], "1 of 3") || strings.Contains(notes[0], "acceptance") {
		t.Errorf("notes = %v, want one note naming only stub", notes)
	}
	if !strings.Contains(got, "example.test/fixture/acceptance") {
		t.Errorf("tool was not given the test-only package; go list printed %q", got)
	}
}
