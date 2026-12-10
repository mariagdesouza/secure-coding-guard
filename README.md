# secure-coding-guard

A drop-in security toolkit for Go projects. It maps the [OWASP Secure Coding Practices Quick Reference Guide](https://owasp.github.io/www-project-secure-coding-practices-quick-reference-guide/stable-en/02-checklist/05-checklist) to concrete, enforceable checks — Semgrep patterns, gosec rules, linter configs, a pre-commit hook, and a CLI scanner — so teams can catch common vulnerabilities at commit time and in CI without building a custom security pipeline from scratch.

The goal is to close the gap between a security checklist on a wiki and the code that ships: every OWASP item that can be checked automatically has a rule, a tool, and a gate (block, warn, or report), all driven from a single `rules.yaml` manifest.

This repo is **not** affiliated with or endorsed by the OWASP Foundation. It is an independent, opinionated mapping of the OWASP checklist to Go-specific tooling.

## What's inside

```
.security/
  rules.yaml              # source-of-truth manifest (54 rules, Go-specific)
  semgrep-owasp-go.yml    # 15 custom Semgrep rules referenced by rules.yaml
  AGENTS.md               # AI assistant security rules (generic, reusable)
hooks/
  pre-commit              # ready-to-install Git pre-commit hook
cmd/scan/
  main.go                 # CLI scanner entry point
internal/
  manifest/               # rules.yaml parser
  scanner/                # tool orchestrator (gitleaks, golangci-lint, semgrep, govulncheck)
  report/                 # output formatters (text, json, sarif)
CLAUDE.md                 # project root pointer → .security/AGENTS.md
README.md
```

### rules.yaml

A YAML manifest that maps every applicable OWASP checklist item to one or more concrete checks. Each rule carries:

| Field      | Purpose |
|------------|---------|
| `id`       | Stable rule ID used in reports, suppressions, and test fixtures (e.g. `GO-IV-01`) |
| `section`  | OWASP checklist section |
| `severity` | `high` / `medium` / `low` |
| `gate`     | `block` (fail the build), `warn` (print only), `report` (log only) |
| `stage`    | `pre-commit` (fast, staged files) or `ci` (slower, full repo) |
| `checks`   | Deterministic tool checks — gosec, golangci-lint, Semgrep, gitleaks, govulncheck |
| `llm`      | Guidance for an LLM reviewer (things tools can't judge) |

The file is a manifest — no tool reads it natively. Its intended uses:

1. **Generate tool configs** — produce `.golangci.yml`, `.pre-commit-config.yaml`, CI pipeline steps.
2. **Drive an LLM reviewer** — feed the `llm` field into a code-review prompt.
3. **Traceability** — every finding links back to an OWASP item via the rule ID.
4. **AI-assistant rules** — the `.security/AGENTS.md` is generated from this manifest.
5. **Checklists** — generate human-readable PR checklists from the rules.

### semgrep-owasp-go.yml

Custom Semgrep rules that `rules.yaml` references by ID. These cover patterns gosec doesn't catch (missing cookie flags, shell injection via `exec.Command("bash", "-c", ...)`, open redirects, sensitive query params, etc.).

### AGENTS.md

AI coding assistant rules (Claude Code, Cursor, Windsurf, etc.) generated from the manifest. All 54 rules are translated into direct instructions the assistant applies while writing code — not just at review time. The file is generic and reusable across any Go project.

### Scanner CLI (`cmd/scan`)

A Go binary that orchestrates the deterministic security tools and produces a unified report. It reads `rules.yaml`, discovers Go packages via `go list`, and runs tools in three tiers:

1. **Module-level** — gitleaks (secrets), govulncheck (CVEs, CI only), go mod verify (checksums, CI only)
2. **Per-package** — golangci-lint (gosec + linters) and semgrep (custom OWASP patterns), parallelized across packages
3. **Cross-package** — architectural rules (planned, not yet implemented)

Each tool's raw findings are mapped to manifest rule IDs, enriched with severity and gate metadata, and filtered through `//owasp-ignore` suppressions. Output formats include plain text, JSON, and SARIF 2.1.0 (for GitHub Code Scanning). The process exits non-zero if any finding has `gate: block`.

```bash
# Quick pre-commit check
go run ./cmd/scan --stage pre-commit

# Full scan with SARIF output for GitHub
go run ./cmd/scan --stage all --format sarif --output results.sarif
```

See [`cmd/scan/README.md`](cmd/scan/README.md) for the full flag reference, execution model, and package layout.

## Adding this to your project

### 1. Copy the `.security` folder

```bash
# From the root of your project:
cp -r /path/to/secure-coding-guard/.security .
```

Or, if you prefer, add `secure-coding-guard` as a Git submodule:

```bash
git submodule add <repo-url> .security/secure-coding-guard
# Then reference .security/secure-coding-guard/semgrep-owasp-go.yml in your configs
```

### 2. Point your AI assistant at the security rules

Add an `AGENTS.md` to your project root (or `CLAUDE.md`, or append to your existing one):

```markdown
For security coding rules, follow .security/AGENTS.md
```

Your AI assistant will apply the 54 rules while writing code, flagging violations before they reach the hook or CI.

### 3. Install the pre-commit hook

The `hooks/pre-commit` script runs three fast checks on staged `.go` files:

1. **gitleaks** — secrets detection
2. **golangci-lint** — linters + gosec (only on new/changed code)
3. **Semgrep** — custom OWASP patterns

Install it:

```bash
# Copy the hook into your project
cp /path/to/secure-coding-guard/hooks/pre-commit .git/hooks/pre-commit
chmod +x .git/hooks/pre-commit
```

Or, if you use the [pre-commit framework](https://pre-commit.com), see the config example below.

### 4. Install the tools

```bash
# gitleaks
brew install gitleaks              # or: go install github.com/gitleaks/gitleaks/v8@latest

# golangci-lint (includes gosec)
brew install golangci-lint         # or: go install github.com/golangci/golangci-lint/cmd/golangci-lint@latest

# Semgrep
pip install semgrep                # or: brew install semgrep

# govulncheck (CI stage)
go install golang.org/x/vuln/cmd/govulncheck@latest
```

### 5. Validate the Semgrep rules

```bash
semgrep --validate --config .security/semgrep-owasp-go.yml
```

Run this once after copying the file and after any edits.

## Pre-commit hook details

The included `hooks/pre-commit` script:

```bash
#!/usr/bin/env bash
set -euo pipefail

STAGED=$(git diff --cached --name-only --diff-filter=ACM -- '*.go')
[ -z "$STAGED" ] && exit 0

echo "==> gitleaks (staged secrets scan)"
gitleaks git --pre-commit --staged --no-banner

echo "==> golangci-lint (new code only)"
golangci-lint run --new-from-rev=HEAD --timeout=2m ./...

echo "==> semgrep (OWASP patterns)"
# shellcheck disable=SC2086
semgrep --config .security/semgrep-owasp-go.yml --error $STAGED
```

The hook gracefully skips any tool that isn't installed — it prints an install hint instead of failing the commit, so it won't break a developer's workflow during rollout.

**What it does not do** (these belong in CI or pre-push):

- `govulncheck ./...` — dependency vulnerability scan (slow, needs network)
- `go test -race ./...` — race-condition detector
- `go mod verify` — module integrity check
- LLM-based diff review — judgment calls that tools can't make

## CI / pre-push checks

Add these to your CI pipeline or a `pre-push` hook:

```yaml
# Example GitHub Actions step
- name: Security checks (CI stage)
  run: |
    govulncheck ./...
    go test -race ./...
    go mod verify
```

For the LLM reviewer (optional):

```yaml
- name: LLM security review
  run: |
    # Extract diff, run secret detection first (never send secrets to the model),
    # then feed the diff + rules.yaml llm fields to your reviewer.
    # See rules.yaml for the per-rule LLM guidance.
```

## pre-commit framework config

If you use [pre-commit](https://pre-commit.com) instead of a raw hook:

```yaml
# .pre-commit-config.yaml
repos:
  - repo: https://github.com/gitleaks/gitleaks
    rev: v8.21.2        # pin to a specific version
    hooks:
      - id: gitleaks

  - repo: https://github.com/golangci/golangci-lint
    rev: v1.62.2        # pin to a specific version
    hooks:
      - id: golangci-lint
        args: ["--new-from-rev=HEAD", "--timeout=2m"]

  - repo: local
    hooks:
      - id: semgrep-owasp
        name: semgrep-owasp-go
        entry: semgrep --config .security/semgrep-owasp-go.yml --error
        language: system
        types: [go]
        pass_filenames: true
```

## Suppression syntax

To suppress a rule on a specific line:

```go
conn, err := sql.Open("postgres", dsn) //owasp-ignore: GO-DB-02 DSN loaded from Vault at startup
```

The reason is **mandatory**. Suppressions should be audited in code review.

## Rule conventions

- LLM rules default to `gate: warn` until you've measured their false-positive rate against a test corpus. Promote high-severity ones to `block` once stable.
- Verify gosec rule IDs (`Gxxx`) against the version you pin — IDs occasionally change between releases.
- `_test.go` files: skip LLM rules; downgrade deterministic rules to `report`, except secrets (gitleaks / G101), which always apply.
- Generated code (`*.pb.go`, `*_gen.go`) and vendored code are excluded by default (see `defaults.exclude_paths` in `rules.yaml`).

## Adding or changing rules

1. Add or edit the rule in `.security/rules.yaml`.
2. If the rule needs a custom Semgrep pattern, add it to `.security/semgrep-owasp-go.yml` and validate with `semgrep --validate`.
3. Write test fixtures (see `semgrep --test` with `// ruleid:` / `// ok:` comments).
4. Update any generated configs (`.golangci.yml`, CI pipeline) to reflect the change.
5. Regenerate `.security/AGENTS.md` from the updated manifest so AI assistants pick up the new rule.

## Limitations

- **Coverage is partial.** The OWASP checklist includes process and infrastructure items (key rotation policies, WAF configuration, etc.) that a code-level tool cannot enforce. See the `out_of_scope` section in `rules.yaml` for the full list.
- **`--no-verify` bypasses hooks.** The pre-commit hook is a convenience gate. CI is the real enforcement point — never skip CI checks.
- **Semgrep patterns are syntactic.** They catch common shapes but miss dynamic or indirect patterns. The LLM reviewer is meant to cover that gap.
- **gosec IDs are version-specific.** Pin your gosec version and verify IDs match.
