---
name: goaudit
description: Audit Go projects for malicious packages, typosquats, known vulnerabilities, capability changes, and code quality using the goaudit CLI. Use when asked to audit, security-scan, vet, or check the health of a Go project or a directory of Go projects; before committing, releasing, or adding a new Go dependency; when investigating whether a dependency is malicious or a typosquat; or when a goaudit run needs to be interpreted, gated in CI, or its baselines updated.
context: fork
agent: general-purpose
model: opus
arguments: [path]
allowed-tools: Bash(goaudit *) Bash(go install *) Read Grep Glob
---

# goaudit

## When invoked

This skill runs in a forked subagent on a cheaper model, so the run and
the raw report stay out of the main conversation. The subagent does not
see the conversation; everything it needs is here.

1. Run `goaudit --path $path` (or `goaudit` in the current directory when
   no path was given). Do not add `--cli`; the JSON is read instead.
2. Read `goaudit-report.json` from the scanned directory. Parse the JSON,
   not the text.
3. Return a compact report and nothing else:
   - the `result:` line and the exit code
   - counts per level: FLAGGED, SECURITY, WARNING, ISSUE
   - every FLAGGED, SECURITY, and WARNING entry in full: level, tool,
     `file:line`, message
   - ISSUE entries grouped by rule with a count, plus the `file:line` of
     each occurrence when a rule has five or fewer
   - any ERROR section (project that could not be scanned) verbatim
4. Do not fix, format, suppress, or edit anything. Do not run
   `--update-baselines`. Do not commit. Fixing is the main session's
   deliberate next step, per the levels below.

`goaudit` audits Go projects for malicious packages, typosquats, known
vulnerabilities, dependency capability changes, and code quality. It
prints a text report and always writes a machine-readable
`goaudit-report.json` into the scanned directory.

Source: https://github.com/thesimpledev/goaudit

## Running it

```sh
goaudit                      # audit the project in the current directory
goaudit --path <dir>         # audit that project
goaudit --path <dir> --cli   # same, but print every finding
goaudit help                 # full built-in reference
```

If `<dir>` has no `go.mod`, or `--recursive` is passed, every Go project
underneath it is discovered and audited separately.

Vendored projects and workspace-vendored monorepos (a `go.work` with a
shared `vendor/` directory) are audited from `vendor/modules.txt`, with
no network needed for the module list. In such a monorepo, a dependency
finding repeats under every member project, because the vendor directory
is shared: fixing it once fixes them all.

The code checks never report a finding located in a `vendor`,
`testdata`, or hidden folder; goaudit drops those itself. `--vendor`
reports the ones in `vendor` folders. Do not add it unless asked: the
dependency checks cover vendored modules either way.

nilaway analyzes only the project's own modules. A function from the
standard library or a dependency is assumed to return a non-nil value,
so a clean nilaway result says nothing about a nil such a call can
return. Without a readable module path nilaway is skipped, with the note
`nilaway skipped: cannot read the project's module path`.

Check that `goaudit` is on `PATH` before relying on it. If it is
missing:

```sh
go install github.com/thesimpledev/goaudit/cmd/goaudit@latest
```

goaudit itself has no dependencies, but several checks come from
optional analyzers. Missing ones are noted and skipped, so a bare
install still audits dependencies and runs `gofmt`, `go vet`,
`go fix -diff`, and `go test -race`. For the full suite:

```sh
go install honnef.co/go/tools/cmd/staticcheck@latest
go install github.com/kisielk/errcheck@latest
go install go.uber.org/nilaway/cmd/nilaway@latest
go install golang.org/x/tools/go/analysis/passes/shadow/cmd/shadow@latest
go install golang.org/x/tools/cmd/deadcode@latest
go install github.com/mgechev/revive@latest
go install github.com/securego/gosec/v2/cmd/gosec@latest
go install golang.org/x/vuln/cmd/govulncheck@latest
go install github.com/google/capslock/cmd/capslock@latest
```

## Reading the output

Findings come at four levels:

| Level | Meaning | Exit code |
|---|---|---|
| `FLAGGED` | known-malicious package (feed or local IOC match) | 1, always |
| `SECURITY` | gosec, govulncheck, or a gained high-risk capability | 2, always |
| `WARNING` | typosquat heuristic; vet, staticcheck's `SA` checks, errcheck, nilaway, shadow, deadcode, gofmt, failing tests, capability report, untidy go.mod | 2, always |
| `ISSUE` | revive, staticcheck's `S1`/`ST1`/`QF`/`U` checks, available modernizations from `go fix` | 2 only with `--fail-on-warn` |

A `WARNING` is a defect with a definite fix, and fails the run on its
own; an `ISSUE` is advice to weigh, and fails only with
`--fail-on-warn`, which also covers projects that could not be scanned.
The `result:` line and the JSON `warnings` count add the two kinds of
warning together — read each entry's own `level` in the JSON `checks`
array, or the label on each text line, to tell a typosquat suspect from
a lint finding.

Exit 0 is clean. Exit 3 means goaudit itself could not run (bad flags,
no projects found), which is a tooling problem, not a finding. A single
project that cannot be scanned shows up as an `ERROR` section and does
not kill the run unless `--fail-on-warn` is set.

**Parse the JSON, not the text.** The text report caps each tool at 10
lines per project and sums the rest into a `+N more` line. The counts on
the `result:` line cover everything, and `goaudit-report.json` is never
capped. Use `--cli` when a human wants to read every line in the
terminal.

`goaudit-report.json` should be gitignored, not committed.

## Flags

| Flag | Default | Meaning |
|---|---|---|
| `--path` | `.` | A project directory, or a parent directory of many projects |
| `--recursive` | false | Scan every Go project under `--path` (automatic when `--path` has no `go.mod`) |
| `--local-ioc` | (none) | Extra IOC file applied to every scanned project |
| `--fail-on-warn` | false | Issues and unscannable projects also fail the run (warnings always do) |
| `--verbose` | false | Include clean modules in the report |
| `--cli` | false | Show every finding in the text report |
| `--update-baselines` | false | Re-record capslock baselines, accepting current capabilities |
| `--vendor` | false | Report code check findings located in `vendor` folders |

## Environment variables

- `GOAUDIT_SKIP_CHECKS` skips checks by name, comma-separated
  (`tidy`, `capslock`, or `test,capslock`). Any other non-empty value
  skips the whole check suite. Use this when a run is too slow,
  especially the first capslock analysis of a large tree.
- `GOAUDIT_FEED_URL` and `GOAUDIT_OSV_FEED_URL` override the threat feed
  endpoints; the value `off` disables that feed.
- `GOAUDIT_DATA_DIR` relocates the shared data directory (Linux default
  `~/.local/share/goaudit`). Persist that directory between ephemeral CI
  runs so the ~10 MB OSV export is not re-downloaded every time.

## Capability baselines

With capslock installed, the first run on a project writes
`.goaudit-capslock.json`, a baseline of what every dependency is *able*
to do. **Commit that file.** It is what makes the capability diff
meaningful across machines and in code review.

Later runs report only capabilities gained since the baseline. A gained
high-risk capability (`EXEC`, `NETWORK`, `SYSTEM_CALLS`,
`ARBITRARY_EXECUTION`, `CGO`, `UNSAFE_POINTER`) is a `SECURITY` finding
and fails the run; other gains are `WARNING`s. A reported gain repeats
every run until it is accepted with `--update-baselines`. Do not run
`--update-baselines` to make a finding go away without first
establishing why the capability appeared.

While `go.sum` is unchanged, capslock is skipped entirely, so
steady-state runs are cheap.

## False positives

### In code: nilaway, shadow, deadcode

These three checks are the only ones goaudit lets a comment suppress.
Fix the code when the finding is real. When it is a false positive,
suppress it at the site with the installed tool version and a reason:

```go
x := f() //nolint:nilaway@v0.0.0-20261202182446-ebc0be1f5d12 // f never returns nil with a nil error
```

The comment goes on the finding's line or on its own on the line above.
Read the version from the `mod` line of
`go version -m $(command -v nilaway)`; shadow and deadcode both report
the `golang.org/x/tools` version.

Messages a suppression can produce, all at `WARNING`:

- `(nolint ignored: no reason given)`, `(nolint ignored: no tool version; use <check>@<installed>)`:
  the comment is incomplete; complete it or fix the code.
- `(nolint written for <check>@<old>, installed <new>: review and update the version)`:
  the tool was upgraded. Re-check the finding against the new analyzer
  before updating the version in the comment; it may now be real.
- `(nolint ignored: cannot read the installed <check> version)`: the
  tool is a local `(devel)` build; install a released version.
- `nolint:<check> hides nothing; remove it`: the comment is stale.
  Remove it.

Every other check is fixed, or uses its own documented mechanism (gosec
`// #nosec G<rule> -- <reason>`, staticcheck `//lint:ignore`, revive
`//revive:disable`). Never use `//nolint` for gosec, govulncheck, vet,
errcheck or staticcheck findings: goaudit does not honor it.

### Dependencies

A typosquat `WARNING` on a module that is genuinely fine, or any other
dependency false positive, is suppressed with an `allow` entry in a
`.goaudit-ioc.json` next to the project's `go.mod`:

```json
{
  "allow": ["github.com/gofrs/uuid"]
}
```

The same file can add local IOC entries. In multi-project mode, a
`.goaudit-ioc.json` at the scan root applies to every project and each
project's own file layers on top.

## CI gating

```sh
goaudit --path . --fail-on-warn
```

That makes any finding at all fail the gate, down to revive's advice
and a project that could not be scanned. Without `--fail-on-warn`,
malicious packages, security findings, and warnings fail.

## What it never does

goaudit does not modify the tree it scans, apart from writing
`goaudit-report.json` and the capslock baseline. Formatting is checked
with `gofmt -l`, modernizations with `go fix -diff`, and go.mod
tidiness with `go mod tidy -diff`; none of them is ever applied. Fixing
what it reports is a separate, deliberate step.
