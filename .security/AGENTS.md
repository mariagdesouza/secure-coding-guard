# Go Secure Coding Rules

Security rules for Go projects, derived from the
[OWASP Secure Coding Practices Quick Reference Guide](https://owasp.github.io/www-project-secure-coding-practices-quick-reference-guide/stable-en/02-checklist/05-checklist).

## How to use this file

Copy the `.security/` folder into your Go project. Then reference this file from
your project's root `AGENTS.md` (or `CLAUDE.md`):

```markdown
For security coding rules, follow .security/AGENTS.md
```

AI coding assistants that read `AGENTS.md` or `CLAUDE.md` on startup (Claude Code,
Cursor, Windsurf, etc.) will apply these rules while writing code.

The companion files in this folder:
- `rules.yaml` — full rule manifest with tool mappings and LLM review guidance
- `semgrep-owasp-go.yml` — custom Semgrep patterns referenced by the rules

## Suppression

To suppress a rule on a specific line:

```go
//owasp-ignore: <rule-id> <reason>
```

The reason is mandatory. Do not suppress without explaining why the rule does not apply.

## Excluded paths

These paths are excluded from security rules:
`vendor/**`, `*.pb.go`, `*_gen.go`, `*.gen.go`, `mock_*.go`, `testdata/**`.

For `_test.go` files: skip judgment-based rules, downgrade deterministic findings to
informational, but always enforce secrets detection (gitleaks / G101).

---

## Input validation

**GO-IV-01 · medium** — Validate all untrusted data with an allow-list approach.
Validate type, range and length. Use a centralized validation routine. Reject on
any validation failure, do not log-and-continue. In HTTP/gRPC handlers, all request
data (`r.FormValue`, `r.URL.Query()`, `mux.Vars`, JSON/proto decoding, `c.Bind`)
must pass through shared validation (validator struct tags or a common `Validate`
function) before reaching business logic, storage or output. Do not use deny-list
checks (`strings.Contains` against bad values).

**GO-IV-02 · medium** — Limit input size. `json.NewDecoder(r.Body)`,
`io.ReadAll(r.Body)` or multipart parsing must be preceded by
`http.MaxBytesReader` or an equivalent server-wide limit. Do not build unbounded
slices or maps from request data.

## Output encoding

**GO-OE-01 · high · BLOCKS commit** — Contextually output-encode all untrusted data
returned to the client. Use `html/template`, not `text/template`, for HTML rendering.
Never use `template.HTML`, `template.JS` or `template.URL` on data derived from
requests or storage. Do not write untrusted data to `http.ResponseWriter` with
`fmt.Fprintf` or `w.Write` in an HTML/JS context. Enforced by gosec G203 and depguard.

**GO-OE-02 · high** — Use parameterized queries for SQL. Use `ldap.EscapeFilter` /
`ldap.EscapeDN` for LDAP. Use `encoding/xml` for XML, not string concatenation.
Enforced by gosec G201, G202.

**GO-OE-03 · high · BLOCKS commit** — Do not issue commands through a shell. Never
use `exec.Command("sh", "-c", ...)` or `exec.Command("bash", "-c", ...)`. Call the
binary directly with separate arguments. Enforced by gosec G204 and Semgrep
`owasp-go-shell-c`.

## Authentication and password management

**GO-AU-01 · high** — Every route must be wrapped by the project's authentication
middleware or interceptor, unless it is clearly public (health checks, static assets,
login). Do not implement ad-hoc authentication logic inside handlers.

**GO-AU-02 · high · BLOCKS commit** — Store credentials only as cryptographically
strong, salted, one-way hashes. Use `golang.org/x/crypto/bcrypt`, argon2 or scrypt
with per-user salts. Never hash passwords with SHA-256/SHA-512/MD5, even if salted.
Never compare password hashes with `==`. Banned packages: `crypto/md5`, `crypto/sha1`,
`crypto/des`, `crypto/rc4` (outside explicitly allow-listed legacy packages). Enforced
by gosec G401, G501, G505 and depguard.

**GO-AU-03 · medium** — Authentication failure responses must not reveal which part
was wrong. Do not return distinguishable messages or status codes for "unknown user"
vs "wrong password". Auth code paths must not fall through to a successful outcome on
error or nil result.

**GO-AU-04 · high · BLOCKS commit** — Never keep secrets in source code or config
files checked into the repo. Load credentials from a secret store or environment at
runtime. Enforced by gitleaks and gosec G101.

**GO-AU-05 · high · BLOCKS commit** — Transmit authentication credentials only via
POST. Never put passwords, tokens, API keys, SSNs or session identifiers in URL query
parameters. Enforced by Semgrep `owasp-go-sensitive-query-param`.

**GO-AU-06 · medium** — Login, password-reset, MFA-verify and token-issuance endpoints
must have rate limiting, lockout or backoff (middleware or in-handler).

**GO-AU-07 · medium** — Reset/invite tokens must be generated with `crypto/rand`, not
`math/rand` or predictable values. They must have an expiry, be single-use, be stored
hashed, and be invalidated after use. Reset emails must be sent only to the
pre-registered address.

**GO-AU-08 · medium** — Compare secrets, tokens, API keys and HMACs using
`crypto/subtle.ConstantTimeCompare` or `hmac.Equal`, never `==` or `bytes.Equal`.

## Session management

**GO-SM-01 · high · BLOCKS commit** — Set `Secure: true` and `HttpOnly: true` on all
cookies. Restrict `Domain` and `Path` to the narrowest scope. Set `SameSite`. Avoid
very long `MaxAge`/`Expires`. Enforced by Semgrep `owasp-go-cookie-missing-secure` and
`owasp-go-cookie-missing-httponly`.

**GO-SM-02 · high** — Session IDs must be generated server-side from `crypto/rand`.
Do not use `math/rand` for session IDs, tokens, nonces or keys (gosec G404 — triage:
ignore shuffling, jitter, sampling). Do not accept client-supplied session IDs without
server lookup.

**GO-SM-03 · medium** — Do not expose session identifiers in URLs, error messages or
logs. Enforced by Semgrep `owasp-go-log-sensitive` and `owasp-go-sensitive-query-param`.

**GO-SM-04 · high** — Generate a new session ID on login, re-authentication and
privilege change. Logout must delete server-side state or revoke the token, not just
clear the client cookie.

**GO-SM-05 · low** — Sessions must have an inactivity timeout and an absolute lifetime.
Do not configure sessions with no expiry or lifetimes measured in weeks.

**GO-SM-06 · high** — State-changing endpoints (POST/PUT/PATCH/DELETE) authenticated
by cookie must have CSRF token validation or SameSite protection. Bearer-token-only
APIs are exempt.

## Access control

**GO-AC-01 · high** — Enforce authorization on every request using a single site-wide
component. Authorization decisions must use trusted server-side data only, never
client-supplied values (role in a JSON body, header, hidden form field, unverified JWT
claims).

**GO-AC-02 · high** — When loading, updating or deleting a record by an ID from the
request, verify that the authenticated principal owns it or has permission
(tenant/org scoping in the query, or an explicit check).

**GO-AC-03 · high** — Access controls must fail securely. If the policy lookup errors,
a config value is empty, or a type assertion fails, deny access. Do not call `next()`
on error paths. Do not default `allowedRoles = nil` to mean "everyone".

**GO-AC-04 · high · BLOCKS commit** — Do not use `jwt.UnsafeAllowNoneSignatureType`,
`jwt.SigningMethodNone` or `ParseUnverified`. Pin the expected signing algorithm.
Validate expiry, audience and issuer. Do not read the key from the token header without
an allow-list. Enforced by Semgrep `owasp-go-jwt-unsafe`.

**GO-AC-05 · low** — Use the `Referer` header only as a supplemental check, never as
the sole authorization decision. Enforced by Semgrep `owasp-go-referer-check`.

## Cryptographic practices

**GO-CR-01 · high · BLOCKS commit** — Use well-vetted, current algorithms. No ECB
mode, no CBC without authentication, no AES-GCM nonce reuse, no fixed nonces/IVs, no
home-grown crypto, no `rsa.EncryptPKCS1v15` for new designs. RSA keys must be ≥ 2048
bits. Prefer AES-GCM, ChaCha20-Poly1305, Ed25519, ECDSA P-256, OAEP. Enforced by
gosec G401, G403, G501, G502, G503, G505.

**GO-CR-02 · high** — Generate all security-relevant random values with `crypto/rand`.
Do not use `math/rand` for tokens, nonces, keys or filenames. Enforced by gosec G404.

**GO-CR-03 · high · BLOCKS commit** — Do not embed keys, salts, IVs or HMAC secrets
as byte-slice or string literals. Do not load keys from files with world-readable
permissions. Enforced by gitleaks and gosec G101.

## Error handling and logging

**GO-EL-01 · medium** — Handle all errors explicitly. Security control errors must
deny by default. Enforced by errcheck and gosec G104.

**GO-EL-02 · medium** — Do not disclose internal error details to clients. Never
return `err.Error()`, SQL errors, file paths, stack traces or internal hostnames in
HTTP responses. Return a generic message with a correlation ID; log the detail
server-side. Enforced by Semgrep `owasp-go-http-error-leaks-err`.

**GO-EL-03 · medium** — Do not expose debugging or stack trace information. Do not
write panic values or `debug.Stack()` output to HTTP responses. Use panic-recovery
middleware on public listeners. Do not expose pprof on the default mux. Enforced by
gosec G108 and Semgrep `owasp-go-debug-stack`.

**GO-EL-04 · high** — Do not log passwords, tokens, session IDs, Authorization or
Cookie headers, structs containing credentials or PII, or full connection strings.
Enforced by Semgrep `owasp-go-log-sensitive`.

**GO-EL-05 · low** — Use the project's structured logger (`slog` or equivalent). Do
not use `fmt.Print*` or `log.Print*` in non-main packages. Do not concatenate
user-controlled strings into log messages (newline injection can forge entries).

**GO-EL-06 · low** — Log authentication attempts, access-control failures, input
validation failures, tampering, invalid session tokens, admin actions and TLS/crypto
failures. Do not silently swallow security-relevant errors.

**GO-EL-07 · medium** — Close resources explicitly. Close HTTP response bodies
(bodyclose), database rows and statements (sqlclosecheck), and check `rows.Err()`
(rowserrcheck). Enforced by golangci-lint and gosec G307.

## Data protection

**GO-DP-01 · medium** — Restrict file permissions (gosec G301, G302, G303, G306).
Remove temp files containing sensitive data on every exit path (`defer os.Remove`).

**GO-DP-02 · medium** — Do not serialize structs with password hashes, tokens or PII
to clients without `json:"-"` or a dedicated response type. Set
`Cache-Control: no-store` on sensitive responses.

## Communication security

**GO-CS-01 · high · BLOCKS commit** — Validate TLS certificates. Never set
`InsecureSkipVerify: true` or `ssh.InsecureIgnoreHostKey()`. Do not fall back to plain
HTTP after a TLS failure. Do not replace certificate pools with an empty/permissive
pool. Enforced by gosec G402, G106.

**GO-CS-02 · medium** — Set `MinVersion: tls.VersionTLS12` (or higher) on every
`tls.Config`. Enforced by Semgrep `owasp-go-tls-no-minversion`.

**GO-CS-03 · medium** — Use TLS for all connections carrying sensitive data or going
to external systems. Do not use `http://` URLs for external hosts (except localhost).
Set read/header timeouts on HTTP servers. Use context on outbound requests. Enforced
by Semgrep `owasp-go-insecure-http-url`, gosec G102, G112, G114, and noctx.

## System configuration

**GO-SC-01 · high · BLOCKS CI** — Keep dependencies patched. `govulncheck ./...`
runs in CI and reports vulnerabilities in code paths you actually call. Keep the `go`
directive and toolchain current.

**GO-SC-02 · medium** — Remove debug endpoints, backdoor users, hard-coded bypass
flags, test fixtures and sample credentials from non-test code. Do not serve
directories broader than the intended static assets with `http.FileServer`. Enforced
by gosec G111.

**GO-SC-03 · low** — Restrict HTTP methods to those the endpoint needs (prefer method
patterns like `"GET /path"` in `net/http` ServeMux). Do not expose framework or
version details in response headers.

## Database security

**GO-DB-01 · high · BLOCKS commit** — Use parameterized queries. Never build SQL with
`fmt.Sprintf` or string concatenation. In ORMs, do not use `db.Raw`, `Exec` or `Where`
with concatenated request-derived values. Validate dynamic identifiers (table, column,
ORDER BY) against an allow-list. Enforced by gosec G201, G202.

**GO-DB-02 · high · BLOCKS commit** — Do not hard-code database credentials in
connection strings. Load from a secret store or environment. Use
`sslmode=verify-full` (or driver equivalent) outside local development. Enforced by
gitleaks, gosec G101, Semgrep `owasp-go-db-conn-literal` and
`owasp-go-db-sslmode-disable`.

**GO-DB-03 · medium** — Close database connections, rows and statements promptly.
Use context for query timeouts. Enforced by sqlclosecheck, rowserrcheck, noctx.

## File management

**GO-FM-01 · high · BLOCKS commit** — Do not pass user-supplied data into file paths.
Use `filepath.Clean` plus a prefix containment check, or `os.Root`-scoped open
(Go 1.24+), or a lookup table. Never send absolute server paths to clients. Enforced
by gosec G304, G305, G110, G111.

**GO-FM-02 · high** — Upload handlers must: enforce a size limit
(`http.MaxBytesReader`), verify type from content (`http.DetectContentType`) not
extension or client Content-Type, generate the stored filename server-side, store
outside the static-serving directory, write without executable permissions, and
require authentication.

**GO-FM-03 · high** — Do not pass user-supplied data into `http.Redirect`. Use an
allow-list of redirect targets or relative paths only. Enforced by Semgrep
`owasp-go-open-redirect`.

**GO-FM-04 · high · BLOCKS commit** — Do not pass user-supplied data to
`plugin.Open`. Use a constant path. Enforced by Semgrep `owasp-go-plugin-open`.

## Memory management

**GO-MM-01 · medium** — Go is memory-safe, but `unsafe` and cgo are not. For cgo or
unsafe code: check buffer lengths on the boundary, free `C.CString` allocations, and
do not retain C pointers after the call returns. Enforced by gosec G103.

**GO-MM-02 · low** — Zero `[]byte` holding raw keys or passwords when done
(`for i := range b { b[i] = 0 }`). Informational; Go's GC and string immutability
limit effectiveness.

## General coding practices

**GO-GC-01 · medium · BLOCKS CI** — Protect shared variables from concurrent access.
Do not share maps or slices between goroutines without a mutex or channel. Avoid
check-then-act sequences on shared state (including TOCTOU on files). Enforced by
`go test -race` and govet copylocks.

**GO-GC-02 · medium** — Guard against integer overflow on type conversions. Do not
narrow `strconv.Atoi` results to `int32`/`int16` without bounds checking. Enforced by
gosec G109, G115.

**GO-GC-03 · medium** — Vet new dependencies. When `go.mod` gains a new module,
assess whether the standard library or an existing dependency already covers the need.
Flag `replace` directives pointing at personal forks or local paths. Run
`go mod verify` and keep `go.sum` committed. Enforced by gomodguard.
