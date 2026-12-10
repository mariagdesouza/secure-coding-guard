package scanner

import (
	"fmt"
	"os"
	"os/exec"
	"strings"
	"sync"

	"github.com/mariadesouza/secure-coding-guard/internal/manifest"
)

// Finding represents a single security finding.
type Finding struct {
	RuleID   string `json:"rule_id"`
	Title    string `json:"title"`
	Severity string `json:"severity"`
	Gate     string `json:"gate"`
	Tool     string `json:"tool"`
	File     string `json:"file"`
	Line     int    `json:"line,omitempty"`
	Column   int    `json:"column,omitempty"`
	Message  string `json:"message"`
	Package  string `json:"package,omitempty"`

	// Suppressed is true if an owasp-ignore comment covers this finding.
	Suppressed bool   `json:"suppressed,omitempty"`
	Reason     string `json:"suppress_reason,omitempty"`
}

// Options configures a scan run.
type Options struct {
	Path    string
	Stage   string
	Verbose bool
}

// Scanner orchestrates the security tools.
type Scanner struct {
	manifest *manifest.Manifest
	opts     Options
}

// New creates a scanner from a manifest and options.
func New(m *manifest.Manifest, opts Options) *Scanner {
	return &Scanner{manifest: m, opts: opts}
}

// Run executes all applicable tool checks and returns findings.
func (s *Scanner) Run(packages []Package) ([]Finding, error) {
	var (
		allFindings []Finding
		mu          sync.Mutex
		errs        []error
	)

	// Module-level tools run once regardless of packages.
	moduleTasks := []struct {
		name string
		fn   func() ([]Finding, error)
	}{
		{"gitleaks", func() ([]Finding, error) {
			return s.runGitleaks()
		}},
		{"govulncheck", func() ([]Finding, error) {
			if s.opts.Stage == "pre-commit" {
				return nil, nil // govulncheck is CI-only
			}
			return s.runGovulncheck()
		}},
		{"go mod verify", func() ([]Finding, error) {
			if s.opts.Stage == "pre-commit" {
				return nil, nil // mod verify is CI-only
			}
			return s.runGoModVerify()
		}},
	}

	// Run module-level tools.
	for _, task := range moduleTasks {
		if !toolAvailable(task.name) {
			if s.opts.Verbose {
				fmt.Fprintf(os.Stderr, "skipping %s (not installed)\n", task.name)
			}
			continue
		}
		if s.opts.Verbose {
			fmt.Fprintf(os.Stderr, "running %s...\n", task.name)
		}
		findings, err := task.fn()
		if err != nil {
			errs = append(errs, fmt.Errorf("%s: %w", task.name, err))
			continue
		}
		allFindings = append(allFindings, findings...)
	}

	// Per-package tools: golangci-lint and semgrep.
	sem := make(chan struct{}, 4) // limit parallelism
	var wg sync.WaitGroup

	for _, pkg := range packages {
		wg.Add(1)
		go func(p Package) {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()

			findings, err := s.runPackageChecks(p)
			mu.Lock()
			defer mu.Unlock()
			if err != nil {
				errs = append(errs, fmt.Errorf("package %s: %w", p.ImportPath, err))
				return
			}
			allFindings = append(allFindings, findings...)
		}(pkg)
	}
	wg.Wait()

	// Map findings to rule IDs from the manifest.
	allFindings = s.mapToRules(allFindings)

	if len(errs) > 0 && s.opts.Verbose {
		for _, e := range errs {
			fmt.Fprintf(os.Stderr, "warning: %v\n", e)
		}
	}

	return allFindings, nil
}

// runPackageChecks runs golangci-lint and semgrep on a single package.
func (s *Scanner) runPackageChecks(pkg Package) ([]Finding, error) {
	var findings []Finding

	if toolAvailable("golangci-lint") {
		if s.opts.Verbose {
			fmt.Fprintf(os.Stderr, "  golangci-lint: %s\n", pkg.ImportPath)
		}
		f, err := s.runGolangciLint(pkg)
		if err != nil {
			return nil, fmt.Errorf("golangci-lint: %w", err)
		}
		findings = append(findings, f...)
	}

	if toolAvailable("semgrep") {
		if s.opts.Verbose {
			fmt.Fprintf(os.Stderr, "  semgrep: %s\n", pkg.ImportPath)
		}
		f, err := s.runSemgrep(pkg)
		if err != nil {
			return nil, fmt.Errorf("semgrep: %w", err)
		}
		findings = append(findings, f...)
	}

	return findings, nil
}

// mapToRules enriches findings with rule metadata from the manifest.
func (s *Scanner) mapToRules(findings []Finding) []Finding {
	for i := range findings {
		if findings[i].RuleID == "" {
			continue
		}
		rule := s.manifest.RuleByID(findings[i].RuleID)
		if rule == nil {
			continue
		}
		findings[i].Title = rule.Title
		findings[i].Severity = rule.Severity
		findings[i].Gate = rule.Gate
	}
	return findings
}

// toolAvailable checks if a command is on the PATH.
func toolAvailable(name string) bool {
	// Normalize compound names.
	cmd := strings.Fields(name)[0]
	_, err := exec.LookPath(cmd)
	return err == nil
}
