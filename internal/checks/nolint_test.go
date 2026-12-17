package checks

import (
	"context"
	"os/exec"
	"path/filepath"
	"reflect"
	"strconv"
	"strings"
	"testing"
)

func TestParseNolint(t *testing.T) {
	cases := []struct {
		name string
		line string
		want []directive
	}{
		{"one check", `x := f() //nolint:nilaway@v1.2.3 // f never returns nil`,
			[]directive{{check: "nilaway", version: "v1.2.3", reason: "f never returns nil"}}},
		{"comma list", `x := f() //nolint:nilaway@v1.2.3,shadow@v0.53.0 // both are false positives`,
			[]directive{
				{check: "nilaway", version: "v1.2.3", reason: "both are false positives"},
				{check: "shadow", version: "v0.53.0", reason: "both are false positives"},
			}},
		{"missing reason", `x := f() //nolint:nilaway@v1.2.3`,
			[]directive{{check: "nilaway", version: "v1.2.3"}}},
		{"empty reason", `x := f() //nolint:nilaway@v1.2.3 //   `,
			[]directive{{check: "nilaway", version: "v1.2.3"}}},
		{"missing version", `x := f() //nolint:nilaway // reason`,
			[]directive{{check: "nilaway", reason: "reason"}}},
		{"own line", `	//nolint:deadcode@v0.53.0 // used by the acceptance suite`,
			[]directive{{check: "deadcode", version: "v0.53.0", reason: "used by the acceptance suite"}}},
		{"bare nolint", `x := f() //nolint // reason`, nil},
		{"not suppressible", `x := f() //nolint:gosec@v2.0.0,vet@v1 // reason`, nil},
		{"mixed keeps only suppressible", `x := f() //nolint:errcheck@v1,shadow@v0.53.0 // reason`,
			[]directive{{check: "shadow", version: "v0.53.0", reason: "reason"}}},
		{"inside string", `s := "//nolint:nilaway@v1.2.3 // reason"`, nil},
		{"inside raw string", "s := `//nolint:nilaway@v1.2.3 // reason`", nil},
		{"after string with slashes", `s := "http://x" //nolint:shadow@v0.53.0 // reason`,
			[]directive{{check: "shadow", version: "v0.53.0", reason: "reason"}}},
		{"ordinary comment", `x := f() // nolint:nilaway@v1 is not a directive`, nil},
		{"no comment", `x := f()`, nil},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := parseNolint(tc.line); !reflect.DeepEqual(got, tc.want) {
				t.Errorf("parseNolint(%q) = %+v, want %+v", tc.line, got, tc.want)
			}
		})
	}
}

func TestParseModVersion(t *testing.T) {
	cases := []struct {
		name, out, want string
	}{
		{"release", "/bin/shadow: go1.27.4\n\tpath\tgolang.org/x/tools/go/analysis/passes/shadow/cmd/shadow\n\tmod\tgolang.org/x/tools\tv0.53.0\th1:abc=\n\tdep\tgolang.org/x/mod\tv0.43.0\th1:def=\n", "v0.53.0"},
		{"pseudo", "/bin/nilaway: go1.27.4\n\tpath\tgo.uber.org/nilaway/cmd/nilaway\n\tmod\tgo.uber.org/nilaway\tv0.0.0-20261202182446-ebc0be1f5d12\th1:abc=\n", "v0.0.0-20261202182446-ebc0be1f5d12"},
		{"devel", "/bin/shadow: go1.27.4\n\tpath\texample.test/shadow\n\tmod\texample.test/shadow\t(devel)\t\n", ""},
		{"garbage", "not a go binary\n", ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := parseModVersion([]byte(tc.out)); got != tc.want {
				t.Errorf("parseModVersion = %q, want %q", got, tc.want)
			}
		})
	}
}

func TestFindingPos(t *testing.T) {
	dir := filepath.FromSlash("/proj")
	cases := []struct {
		name, detail, file string
		line               int
		ok                 bool
	}{
		{"absolute", "/proj/main.go:26:14: Potential nil panic detected.", "/proj/main.go", 26, true},
		{"relative", "lib/x.go:3:6: unreachable func: helper", "/proj/lib/x.go", 3, true},
		{"no position", "deadcode: boom", "", 0, false},
		{"no line number", "/proj/main.go: something", "", 0, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			file, line, ok := findingPos(dir, tc.detail)
			if ok != tc.ok || line != tc.line || (ok && file != filepath.FromSlash(tc.file)) {
				t.Errorf("findingPos(%q) = %q, %d, %v; want %q, %d, %v", tc.detail, file, line, ok, tc.file, tc.line, tc.ok)
			}
		})
	}
}

// nolintFixture writes a one-package module whose main.go holds src and
// returns the module directory.
func nolintFixture(t *testing.T, src string) string {
	t.Helper()
	dir := t.TempDir()
	writeFixture(t, dir, map[string]string{
		"go.mod":  "module example.test/fixture\n\ngo 1.23\n",
		"main.go": src,
	})
	return dir
}

func nilawayAt(dir string, line int) Issue {
	return Issue{Tool: "nilaway", Detail: filepath.Join(dir, "main.go") + ":" + strconv.Itoa(line) + ":2: Potential nil panic detected.", Level: LevelWarning}
}

var installed = map[string]string{"nilaway": "v1.2.3", "shadow": "v0.53.0", "deadcode": "v0.53.0"}

func TestApplyNolintSuppressesMatchingFinding(t *testing.T) {
	src := "package main\n\n" +
		"func main() {\n" +
		"\tx := f() //nolint:nilaway@v1.2.3 // f never returns nil\n" + // line 4
		"\t//nolint:nilaway@v1.2.3 // same, on the line above\n" +
		"\ty := f()\n" + // line 6
		"}\n"
	dir := nolintFixture(t, src)
	issues := []Issue{nilawayAt(dir, 4), nilawayAt(dir, 6)}
	if got := applyNolint(dir, issues, []string{dir}, installed); len(got) != 0 {
		t.Errorf("issues = %+v, want both suppressed", got)
	}
}

func TestApplyNolintExplainsIgnoredComment(t *testing.T) {
	cases := []struct {
		name, comment, version, want string
	}{
		{"no reason", "//nolint:nilaway@v1.2.3", "v1.2.3", "nolint ignored: no reason given"},
		{"no version", "//nolint:nilaway // reason", "v1.2.3", "nolint ignored: no tool version; use nilaway@v1.2.3"},
		{"other version", "//nolint:nilaway@v1.0.0 // reason", "v1.2.3", "nolint written for nilaway@v1.0.0, installed v1.2.3: review and update the version"},
		{"unreadable version", "//nolint:nilaway@v1.2.3 // reason", "", "nolint ignored: cannot read the installed nilaway version"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			dir := nolintFixture(t, "package main\n\nfunc main() {\n\tx := f() "+tc.comment+"\n}\n")
			got := applyNolint(dir, []Issue{nilawayAt(dir, 4)}, []string{dir}, map[string]string{"nilaway": tc.version})
			if len(got) != 1 || got[0].Level != LevelWarning || !strings.HasSuffix(got[0].Detail, "("+tc.want+")") {
				t.Errorf("issues = %+v, want the finding kept with (%s)", got, tc.want)
			}
		})
	}
}

func TestApplyNolintOnlyHidesTheNamedCheck(t *testing.T) {
	dir := nolintFixture(t, "package main\n\nfunc main() {\n\tx := f() //nolint:nilaway@v1.2.3,gosec@v2.0.0 // reason\n}\n")
	shadow := Issue{Tool: "shadow", Detail: filepath.Join(dir, "main.go") + ":4:2: declaration of \"x\" shadows declaration at line 3", Level: LevelWarning}
	gosec := Issue{Tool: "gosec", Detail: filepath.Join(dir, "main.go") + ":4:2: G104", Level: LevelSecurity}
	got := applyNolint(dir, []Issue{nilawayAt(dir, 4), shadow, gosec}, []string{dir}, installed)
	if !reflect.DeepEqual(got, []Issue{shadow, gosec}) {
		t.Errorf("issues = %+v, want only the shadow and gosec findings, unchanged", got)
	}
}

func TestApplyNolintReportsStaleComment(t *testing.T) {
	dir := nolintFixture(t, "package main\n\nfunc main() {\n\tx := f() //nolint:shadow@v0.53.0 // reason\n}\n")
	got := applyNolint(dir, nil, []string{dir}, installed)
	want := []Issue{{Tool: "shadow", Detail: "main.go:4: nolint:shadow hides nothing; remove it", Level: LevelWarning}}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("issues = %+v, want %+v", got, want)
	}
}

func TestApplyNolintStaleOnlyForCheckedPackagesAndToolsThatRan(t *testing.T) {
	dir := nolintFixture(t, "package main\n\nfunc main() {\n\tx := f() //nolint:shadow@v0.53.0,deadcode@v0.53.0 // reason\n}\n")
	if got := applyNolint(dir, nil, nil, installed); len(got) != 0 {
		t.Errorf("unchecked package: issues = %+v, want none", got)
	}
	if got := applyNolint(dir, nil, []string{dir}, map[string]string{"nilaway": "v1.2.3"}); len(got) != 0 {
		t.Errorf("tools did not run: issues = %+v, want none", got)
	}
}

// TestRunHonorsVersionedNolintWithShadow runs the real shadow binary on a
// fixture with a shadowed err, with no comment, a comment for the
// installed version, and a comment for some other version.
func TestRunHonorsVersionedNolintWithShadow(t *testing.T) {
	if _, err := exec.LookPath("shadow"); err != nil {
		t.Skip("shadow not installed")
	}
	version := toolVersion("shadow")
	if version == "" {
		t.Skip("cannot read the installed shadow version")
	}
	src := func(comment string) string {
		return "package fixture\n\nimport \"errors\"\n\nfunc F() error {\n\terr := errors.New(\"a\")\n\tif err != nil {\n" +
			"\t\terr := errors.New(\"b\") " + comment + "\n\t\t_ = err\n\t}\n\treturn err\n}\n"
	}
	tool := Tool{Name: "shadow", Args: []string{"shadow", "./..."}, Parse: lineParser("shadow", false)}
	cases := []struct {
		name, comment string
		want          int
		note          string
	}{
		{"no comment", "", 1, ""},
		{"installed version", "//nolint:shadow@" + version + " // only the inner err is used here", 0, ""},
		{"other version", "//nolint:shadow@v0.0.1 // only the inner err is used here", 1,
			"(nolint written for shadow@v0.0.1, installed " + version + ": review and update the version)"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			issues, _ := Run(context.Background(), nolintFixture(t, src(tc.comment)), []Tool{tool}, Options{})
			if len(issues) != tc.want {
				t.Fatalf("issues = %+v, want %d", issues, tc.want)
			}
			if tc.note != "" && !strings.HasSuffix(issues[0].Detail, tc.note) {
				t.Errorf("detail = %q, want it to end with %q", issues[0].Detail, tc.note)
			}
		})
	}
}
