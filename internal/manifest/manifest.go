package manifest

import (
	"fmt"
	"os"

	"gopkg.in/yaml.v3"
)

// Manifest is the top-level structure of rules.yaml.
type Manifest struct {
	Defaults Defaults `yaml:"defaults"`
	Rules    []Rule   `yaml:"rules"`
	Tooling  Tooling  `yaml:"tooling"`
}

// Defaults holds global configuration.
type Defaults struct {
	ExcludePaths []string `yaml:"exclude_paths"`
}

// Rule is a single security rule from the manifest.
type Rule struct {
	ID       string   `yaml:"id"`
	Title    string   `yaml:"title"`
	Section  string   `yaml:"section"`
	OWASP    []string `yaml:"owasp"`
	Severity string   `yaml:"severity"`
	Gate     string   `yaml:"gate"`
	Stage    string   `yaml:"stage"`
	Checks   Checks   `yaml:"checks"`
	LLM      *LLM     `yaml:"llm,omitempty"`
}

// Checks holds the deterministic tool checks for a rule.
type Checks struct {
	Gosec    []string `yaml:"gosec,omitempty"`
	Semgrep  []string `yaml:"semgrep,omitempty"`
	Gitleaks bool     `yaml:"gitleaks,omitempty"`
	Linters  []string `yaml:"linters,omitempty"`
}

// LLM holds the guidance for the LLM reviewer.
type LLM struct {
	Prompt string `yaml:"prompt"`
	Gate   string `yaml:"gate"`
}

// Tooling holds tool version and configuration hints.
type Tooling struct {
	Gitleaks    ToolInfo `yaml:"gitleaks"`
	GolangciLint ToolInfo `yaml:"golangci-lint"`
	Semgrep     ToolInfo `yaml:"semgrep"`
	Govulncheck ToolInfo `yaml:"govulncheck"`
}

// ToolInfo holds metadata about an external tool.
type ToolInfo struct {
	MinVersion string `yaml:"min_version"`
	Install    string `yaml:"install"`
}

// Load reads and parses a rules.yaml file.
func Load(path string) (*Manifest, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("reading %s: %w", path, err)
	}

	var m Manifest
	if err := yaml.Unmarshal(data, &m); err != nil {
		return nil, fmt.Errorf("parsing %s: %w", path, err)
	}

	return &m, nil
}

// RulesByStage returns rules filtered by stage ("pre-commit", "ci", or "all").
func (m *Manifest) RulesByStage(stage string) []Rule {
	if stage == "all" {
		return m.Rules
	}
	var filtered []Rule
	for _, r := range m.Rules {
		if r.Stage == stage {
			filtered = append(filtered, r)
		}
	}
	return filtered
}

// RuleByID returns the rule with the given ID, or nil if not found.
func (m *Manifest) RuleByID(id string) *Rule {
	for i := range m.Rules {
		if m.Rules[i].ID == id {
			return &m.Rules[i]
		}
	}
	return nil
}
