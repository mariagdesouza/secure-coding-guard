package scanner

import (
	"bufio"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
)

// --- gitleaks ---

func (s *Scanner) runGitleaks() ([]Finding, error) {
	cmd := exec.Command("gitleaks", "git", "--no-banner", "-f", "json", "-r", s.opts.Path)

	out, err := cmd.Output()
	if err != nil {
		// gitleaks exits non-zero when it finds leaks.
		if exitErr, ok := err.(*exec.ExitError); ok && exitErr.ExitCode() == 1 {
			// Findings present — parse the output.
		} else {
			return nil, fmt.Errorf("gitleaks: %w", err)
		}
	}

	if len(out) == 0 {
		return nil, nil
	}

	var leaks []struct {
		RuleID    string `json:"RuleID"`
		File      string `json:"File"`
		StartLine int    `json:"StartLine"`
		Match     string `json:"Match"`
		Secret    string `json:"Secret"`
	}
	if err := json.Unmarshal(out, &leaks); err != nil {
		return nil, fmt.Errorf("parsing gitleaks output: %w", err)
	}

	var findings []Finding
	for _, leak := range leaks {
		findings = append(findings, Finding{
			RuleID:  "GO-AU-04", // secrets in code
			Tool:    "gitleaks",
			File:    leak.File,
			Line:    leak.StartLine,
			Message: fmt.Sprintf("secret detected: %s", leak.RuleID),
			Gate:    "block",
		})
	}
	return findings, nil
}

// --- golangci-lint ---

type golangciResult struct {
	Issues []struct {
		FromLinter string `json:"FromLinter"`
		Text       string `json:"Text"`
		Pos        struct {
			Filename string `json:"Filename"`
			Line     int    `json:"Line"`
			Column   int    `json:"Column"`
		} `json:"Pos"`
	} `json:"Issues"`
}

func (s *Scanner) runGolangciLint(pkg Package) ([]Finding, error) {
	cmd := exec.Command("golangci-lint", "run",
		"--out-format=json",
		"--timeout=2m",
		fmt.Sprintf("%s/...", pkg.Dir),
	)
	cmd.Dir = s.opts.Path

	out, err := cmd.Output()
	if err != nil {
		// golangci-lint exits non-zero on findings.
		if _, ok := err.(*exec.ExitError); !ok {
			return nil, fmt.Errorf("golangci-lint: %w", err)
		}
	}

	if len(out) == 0 {
		return nil, nil
	}

	var result golangciResult
	if err := json.Unmarshal(out, &result); err != nil {
		return nil, fmt.Errorf("parsing golangci-lint output: %w", err)
	}

	var findings []Finding
	for _, issue := range result.Issues {
		f := Finding{
			Tool:    "golangci-lint/" + issue.FromLinter,
			File:    issue.Pos.Filename,
			Line:    issue.Pos.Line,
			Column:  issue.Pos.Column,
			Message: issue.Text,
			Package: pkg.ImportPath,
		}

		// Map gosec rule IDs to our rule IDs.
		f.RuleID = mapGosecToRule(issue.FromLinter, issue.Text)

		findings = append(findings, f)
	}
	return findings, nil
}

// mapGosecToRule maps a gosec finding to our manifest rule ID.
func mapGosecToRule(linter, text string) string {
	if linter != "gosec" {
		return mapLinterToRule(linter)
	}

	// Extract the Gxxx ID from the message.
	gosecID := extractGosecID(text)

	gosecMap := map[string]string{
		"G101": "GO-AU-04", // hard-coded credentials
		"G103": "GO-MM-01", // unsafe usage
		"G104": "GO-EL-01", // unhandled errors
		"G108": "GO-EL-03", // pprof on default mux
		"G109": "GO-GC-02", // integer overflow
		"G110": "GO-FM-01", // path traversal (decompression)
		"G111": "GO-SC-02", // http.FileServer directory listing
		"G112": "GO-CS-03", // server without timeouts
		"G114": "GO-CS-03", // http requests without context
		"G115": "GO-GC-02", // integer conversion overflow
		"G201": "GO-DB-01", // SQL injection (Sprintf)
		"G202": "GO-DB-01", // SQL injection (string concat)
		"G203": "GO-OE-01", // template injection
		"G204": "GO-OE-03", // command injection
		"G301": "GO-DP-01", // dir permissions
		"G302": "GO-DP-01", // file permissions
		"G303": "GO-DP-01", // temp file creation
		"G304": "GO-FM-01", // file path traversal
		"G305": "GO-FM-01", // zip slip
		"G306": "GO-DP-01", // file permissions on write
		"G307": "GO-EL-07", // close not deferred
		"G401": "GO-CR-01", // weak crypto
		"G402": "GO-CS-01", // TLS InsecureSkipVerify
		"G403": "GO-CR-01", // RSA key size
		"G404": "GO-CR-02", // math/rand
		"G501": "GO-CR-01", // crypto/md5
		"G502": "GO-CR-01", // crypto/des
		"G503": "GO-CR-01", // crypto/rc4
		"G505": "GO-AU-02", // crypto/sha1
	}

	if ruleID, ok := gosecMap[gosecID]; ok {
		return ruleID
	}
	return ""
}

// mapLinterToRule maps non-gosec linters to rule IDs.
func mapLinterToRule(linter string) string {
	linterMap := map[string]string{
		"errcheck":      "GO-EL-01",
		"bodyclose":     "GO-EL-07",
		"sqlclosecheck": "GO-DB-03",
		"rowserrcheck":  "GO-DB-03",
		"noctx":         "GO-CS-03",
	}
	if ruleID, ok := linterMap[linter]; ok {
		return ruleID
	}
	return ""
}

func extractGosecID(text string) string {
	// Gosec messages typically contain "Gxxx" or "(Gxxx)".
	for _, part := range strings.Fields(text) {
		part = strings.Trim(part, "()")
		if len(part) == 4 && part[0] == 'G' {
			if _, err := strconv.Atoi(part[1:]); err == nil {
				return part
			}
		}
	}
	return ""
}

// --- Semgrep ---

type semgrepResult struct {
	Results []struct {
		CheckID string `json:"check_id"`
		Path    string `json:"path"`
		Start   struct {
			Line int `json:"line"`
			Col  int `json:"col"`
		} `json:"start"`
		Extra struct {
			Message string `json:"message"`
		} `json:"extra"`
	} `json:"results"`
}

func (s *Scanner) runSemgrep(pkg Package) ([]Finding, error) {
	configPath := filepath.Join(s.opts.Path, ".security", "semgrep-owasp-go.yml")

	// Collect .go files in the package.
	var goFiles []string
	for _, f := range pkg.GoFiles {
		goFiles = append(goFiles, filepath.Join(pkg.Dir, f))
	}
	if len(goFiles) == 0 {
		return nil, nil
	}

	args := []string{"--config", configPath, "--json", "--no-git-ignore"}
	args = append(args, goFiles...)

	cmd := exec.Command("semgrep", args...)
	cmd.Dir = s.opts.Path

	out, err := cmd.Output()
	if err != nil {
		if _, ok := err.(*exec.ExitError); !ok {
			return nil, fmt.Errorf("semgrep: %w", err)
		}
	}

	if len(out) == 0 {
		return nil, nil
	}

	var result semgrepResult
	if err := json.Unmarshal(out, &result); err != nil {
		return nil, fmt.Errorf("parsing semgrep output: %w", err)
	}

	var findings []Finding
	for _, r := range result.Results {
		f := Finding{
			Tool:    "semgrep",
			File:    r.Path,
			Line:    r.Start.Line,
			Column:  r.Start.Col,
			Message: r.Extra.Message,
			Package: pkg.ImportPath,
			RuleID:  mapSemgrepToRule(r.CheckID),
		}
		findings = append(findings, f)
	}
	return findings, nil
}

// mapSemgrepToRule maps a Semgrep check ID to our manifest rule ID.
func mapSemgrepToRule(checkID string) string {
	semgrepMap := map[string]string{
		"owasp-go-cookie-missing-secure":   "GO-SM-01",
		"owasp-go-cookie-missing-httponly": "GO-SM-01",
		"owasp-go-shell-c":                "GO-OE-03",
		"owasp-go-open-redirect":          "GO-FM-03",
		"owasp-go-sensitive-query-param":   "GO-AU-05",
		"owasp-go-http-error-leaks-err":   "GO-EL-02",
		"owasp-go-debug-stack":            "GO-EL-03",
		"owasp-go-log-sensitive":          "GO-EL-04",
		"owasp-go-tls-no-minversion":      "GO-CS-02",
		"owasp-go-jwt-unsafe":             "GO-AC-04",
		"owasp-go-referer-check":          "GO-AC-05",
		"owasp-go-db-conn-literal":        "GO-DB-02",
		"owasp-go-db-sslmode-disable":     "GO-DB-02",
		"owasp-go-plugin-open":            "GO-FM-04",
		"owasp-go-insecure-http-url":      "GO-CS-03",
	}
	if ruleID, ok := semgrepMap[checkID]; ok {
		return ruleID
	}
	return ""
}

// --- govulncheck ---

func (s *Scanner) runGovulncheck() ([]Finding, error) {
	cmd := exec.Command("govulncheck", "-json", "./...")
	cmd.Dir = s.opts.Path

	out, err := cmd.Output()
	if err != nil {
		if _, ok := err.(*exec.ExitError); !ok {
			return nil, fmt.Errorf("govulncheck: %w", err)
		}
	}

	// govulncheck JSON output is a stream of messages.
	// We look for "finding" messages.
	var findings []Finding
	scanner := bufio.NewScanner(strings.NewReader(string(out)))
	for scanner.Scan() {
		line := scanner.Text()
		var msg map[string]json.RawMessage
		if err := json.Unmarshal([]byte(line), &msg); err != nil {
			continue
		}

		if _, ok := msg["finding"]; !ok {
			continue
		}

		var finding struct {
			OSV   string `json:"osv"`
			Trace []struct {
				Module  string `json:"module"`
				Package string `json:"package"`
				Function string `json:"function"`
				Position *struct {
					Filename string `json:"filename"`
					Line     int    `json:"line"`
				} `json:"position,omitempty"`
			} `json:"trace"`
		}
		if err := json.Unmarshal(msg["finding"], &finding); err != nil {
			continue
		}

		f := Finding{
			RuleID:  "GO-SC-01",
			Tool:    "govulncheck",
			Message: fmt.Sprintf("vulnerability %s", finding.OSV),
			Gate:    "block",
		}

		// Use the first trace entry with a position.
		for _, t := range finding.Trace {
			if t.Position != nil {
				f.File = t.Position.Filename
				f.Line = t.Position.Line
				f.Package = t.Package
				break
			}
		}

		findings = append(findings, f)
	}

	return findings, nil
}

// --- go mod verify ---

func (s *Scanner) runGoModVerify() ([]Finding, error) {
	cmd := exec.Command("go", "mod", "verify")
	cmd.Dir = s.opts.Path

	out, err := cmd.CombinedOutput()
	if err != nil {
		// Non-zero exit means verification failed.
		return []Finding{{
			RuleID:  "GO-GC-03",
			Tool:    "go mod verify",
			Message: strings.TrimSpace(string(out)),
			Gate:    "block",
		}}, nil
	}

	return nil, nil
}

// --- Suppressions ---

// ApplySuppressions reads source files and marks findings that have
// an //owasp-ignore comment on the same line.
func ApplySuppressions(findings []Finding) []Finding {
	// Cache file contents to avoid re-reading.
	cache := make(map[string][]string)

	var result []Finding
	for _, f := range findings {
		if f.File == "" || f.Line == 0 {
			result = append(result, f)
			continue
		}

		lines, ok := cache[f.File]
		if !ok {
			data, err := os.ReadFile(f.File)
			if err != nil {
				result = append(result, f)
				continue
			}
			lines = strings.Split(string(data), "\n")
			cache[f.File] = lines
		}

		if f.Line <= len(lines) {
			line := lines[f.Line-1]
			if idx := strings.Index(line, "//owasp-ignore:"); idx >= 0 {
				comment := strings.TrimSpace(line[idx+len("//owasp-ignore:"):])
				parts := strings.SplitN(comment, " ", 2)
				if len(parts) >= 1 && parts[0] == f.RuleID {
					f.Suppressed = true
					if len(parts) >= 2 {
						f.Reason = parts[1]
					}
				}
			}
		}

		if !f.Suppressed {
			result = append(result, f)
		}
	}
	return result
}
