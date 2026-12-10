# cmd/scan

CLI entry point for `secure-coding-guard` — a Go binary that orchestrates deterministic security tools against the OWASP Secure Coding Practices checklist.

## Usage

```bash
go run ./cmd/scan \
  --path .              \
  --config .security/rules.yaml \
  --stage pre-commit    \
  --format text
```

### Flags

| Flag | Default | Description |
|------|---------|-------------|
| `--path` | `.` | Path to the Go module to scan |
| `--config` | `.security/rules.yaml` | Path to the rules manifest |
| `--format` | `text` | Output format: `text`, `json`, `sarif` |
| `--output` | stdout | Write report to a file instead of stdout |
| `--stage` | `all` | Which rules to run: `pre-commit`, `ci`, `all` |
| `--verbose` | `false` | Print tool output and progress to stderr |

### Exit codes

- **0** — no blocking findings
- **1** — at least one finding with `gate: block`, or a fatal error

## How the scan runs

The scanner follows a three-tier execution model. Each tier runs in order and can run independently.

### 1. Load the manifest

`internal/manifest` parses `.security/rules.yaml` into a structured `Manifest`. Every rule carries an ID, severity, gate (block/warn/report), stage (pre-commit/ci), and the deterministic tool checks it maps to.

### 2. Discover packages

`internal/scanner/packages.go` runs `go list -json ./...` against the target module and streams the concatenated JSON objects into `[]Package` structs. Each package carries its import path, directory, and list of `.go` files.

### 3. Run tools (three tiers)

`internal/scanner/scanner.go` orchestrates tool execution:

**Tier 3 — Module-level tools** (run once across the whole module):

| Tool | What it checks | Maps to |
|------|---------------|---------|
| `gitleaks` | Secrets in git history | GO-AU-04 |
| `govulncheck` | Known vulnerabilities in dependencies (CI only) | GO-SC-01 |
| `go mod verify` | Module checksum integrity (CI only) | GO-GC-03 |

These run sequentially before per-package checks. If a tool is not installed, it is skipped with a warning (when `--verbose` is set).

**Tier 1 — Per-package tools** (run once per Go package, parallelized):

| Tool | What it checks | Rule mapping |
|------|---------------|-------------|
| `golangci-lint` | gosec rules (G101–G505), errcheck, bodyclose, noctx, sqlclosecheck, rowserrcheck | Mapped via gosec ID → rule ID (e.g. G201 → GO-DB-01) and linter name → rule ID |
| `semgrep` | 15 custom OWASP patterns from `semgrep-owasp-go.yml` | Mapped via check ID → rule ID (e.g. owasp-go-cookie-missing-secure → GO-SM-01) |

Per-package checks are parallelized with a concurrency limit of 4 (semaphore). Each package's `.go` files are passed directly to semgrep; golangci-lint receives the package directory.

**Tier 2 — Cross-package rules** are not yet implemented. These would cover architectural patterns that span multiple packages (e.g. "every HTTP handler must call the auth middleware").

### 4. Map findings to rules

After all tools finish, `mapToRules()` enriches each finding with metadata from the manifest — title, severity, and gate — using the rule ID that the tool-specific mapper assigned.

### 5. Apply suppressions

`ApplySuppressions()` reads the source file for each finding and checks whether the flagged line contains an `//owasp-ignore: <rule-id> <reason>` comment. Matched findings are removed from the output. The reason field is mandatory.

### 6. Write the report

`internal/report` writes findings in one of three formats:

- **text** — Human-readable, grouped by package, sorted by severity (high → low). Prints a summary line with counts by severity.
- **json** — Raw JSON array of all findings, pretty-printed.
- **sarif** — SARIF 2.1.0 for GitHub Code Scanning integration. Includes rule definitions (ID, description, default level) derived from the manifest, plus result locations with file/line/column.

## Package layout

```
cmd/scan/
  main.go                  # CLI entry point and flag parsing

internal/
  manifest/
    manifest.go            # rules.yaml parser (Load, RulesByStage, RuleByID)

  scanner/
    scanner.go             # Orchestrator: tier execution, parallelism, rule mapping
    packages.go            # Package discovery via `go list -json`
    tools.go               # Tool runners + ID mapping:
                           #   runGitleaks()       → GO-AU-04
                           #   runGolangciLint()   → gosec/linter ID mapping
                           #   runSemgrep()        → semgrep check ID mapping
                           #   runGovulncheck()    → GO-SC-01
                           #   runGoModVerify()     → GO-GC-03
                           #   ApplySuppressions() → //owasp-ignore parsing

  report/
    report.go              # Output formatters (text, json, sarif)
```

## Prerequisites

The scanner gracefully skips any tool that is not installed. At minimum, install the tools for the stage you plan to run:

**Pre-commit stage:**
- `gitleaks`
- `golangci-lint` (with gosec enabled)
- `semgrep`

**CI stage** (adds):
- `govulncheck`
- `go mod verify` (built into Go)

## Examples

```bash
# Quick pre-commit check, text output
go run ./cmd/scan --stage pre-commit

# Full scan, SARIF output for GitHub Code Scanning
go run ./cmd/scan --stage all --format sarif --output results.sarif

# CI pipeline, fail on blocking findings
go run ./cmd/scan --stage ci --format sarif --output results.sarif
if [ $? -ne 0 ]; then echo "Security findings detected"; fi

# Verbose mode to see which tools run
go run ./cmd/scan --verbose --stage all
```
