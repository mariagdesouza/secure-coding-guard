package report

import (
	"encoding/json"
	"fmt"
	"io"
	"sort"
	"strings"

	"github.com/mariadesouza/secure-coding-guard/internal/manifest"
	"github.com/mariadesouza/secure-coding-guard/internal/scanner"
)

// Write outputs findings in the requested format.
func Write(w io.Writer, findings []scanner.Finding, format string, m *manifest.Manifest) error {
	switch format {
	case "json":
		return writeJSON(w, findings)
	case "sarif":
		return writeSARIF(w, findings, m)
	case "text":
		return writeText(w, findings)
	default:
		return fmt.Errorf("unknown format: %s", format)
	}
}

func writeJSON(w io.Writer, findings []scanner.Finding) error {
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(findings)
}

func writeText(w io.Writer, findings []scanner.Finding) error {
	if len(findings) == 0 {
		fmt.Fprintln(w, "No findings.")
		return nil
	}

	// Group by severity.
	sort.Slice(findings, func(i, j int) bool {
		return severityRank(findings[i].Severity) > severityRank(findings[j].Severity)
	})

	// Summary.
	counts := map[string]int{}
	for _, f := range findings {
		counts[f.Severity]++
	}
	fmt.Fprintf(w, "Found %d issues", len(findings))
	var parts []string
	for _, sev := range []string{"high", "medium", "low"} {
		if c, ok := counts[sev]; ok {
			parts = append(parts, fmt.Sprintf("%d %s", c, sev))
		}
	}
	if len(parts) > 0 {
		fmt.Fprintf(w, " (%s)", strings.Join(parts, ", "))
	}
	fmt.Fprintln(w)
	fmt.Fprintln(w)

	// Per-package grouping.
	byPkg := map[string][]scanner.Finding{}
	var pkgOrder []string
	for _, f := range findings {
		pkg := f.Package
		if pkg == "" {
			pkg = "(module)"
		}
		if _, seen := byPkg[pkg]; !seen {
			pkgOrder = append(pkgOrder, pkg)
		}
		byPkg[pkg] = append(byPkg[pkg], f)
	}

	for _, pkg := range pkgOrder {
		fmt.Fprintf(w, "%s\n", pkg)
		for _, f := range byPkg[pkg] {
			location := f.File
			if f.Line > 0 {
				location = fmt.Sprintf("%s:%d", f.File, f.Line)
			}
			fmt.Fprintf(w, "  %-10s %-8s %-20s %s\n", f.RuleID, f.Severity, location, f.Message)
		}
		fmt.Fprintln(w)
	}

	return nil
}

// --- SARIF output ---

// SARIF 2.1.0 structures (minimal subset).
type sarifLog struct {
	Schema  string     `json:"$schema"`
	Version string     `json:"version"`
	Runs    []sarifRun `json:"runs"`
}

type sarifRun struct {
	Tool    sarifTool     `json:"tool"`
	Results []sarifResult `json:"results"`
}

type sarifTool struct {
	Driver sarifDriver `json:"driver"`
}

type sarifDriver struct {
	Name  string      `json:"name"`
	Rules []sarifRule `json:"rules,omitempty"`
}

type sarifRule struct {
	ID               string            `json:"id"`
	ShortDescription sarifMultiformat  `json:"shortDescription"`
	DefaultConfig    *sarifRuleConfig  `json:"defaultConfiguration,omitempty"`
}

type sarifRuleConfig struct {
	Level string `json:"level"`
}

type sarifMultiformat struct {
	Text string `json:"text"`
}

type sarifResult struct {
	RuleID    string           `json:"ruleId"`
	Level     string           `json:"level"`
	Message   sarifMultiformat `json:"message"`
	Locations []sarifLocation  `json:"locations,omitempty"`
}

type sarifLocation struct {
	PhysicalLocation sarifPhysical `json:"physicalLocation"`
}

type sarifPhysical struct {
	ArtifactLocation sarifArtifact `json:"artifactLocation"`
	Region           *sarifRegion  `json:"region,omitempty"`
}

type sarifArtifact struct {
	URI string `json:"uri"`
}

type sarifRegion struct {
	StartLine   int `json:"startLine,omitempty"`
	StartColumn int `json:"startColumn,omitempty"`
}

func writeSARIF(w io.Writer, findings []scanner.Finding, m *manifest.Manifest) error {
	// Build rules from the manifest.
	var rules []sarifRule
	seen := map[string]bool{}
	for _, f := range findings {
		if f.RuleID == "" || seen[f.RuleID] {
			continue
		}
		seen[f.RuleID] = true
		r := m.RuleByID(f.RuleID)
		title := f.RuleID
		if r != nil && r.Title != "" {
			title = r.Title
		}
		level := "warning"
		if r != nil && r.Gate == "block" {
			level = "error"
		}
		rules = append(rules, sarifRule{
			ID:               f.RuleID,
			ShortDescription: sarifMultiformat{Text: title},
			DefaultConfig:    &sarifRuleConfig{Level: level},
		})
	}

	// Build results.
	var results []sarifResult
	for _, f := range findings {
		level := "warning"
		if f.Gate == "block" {
			level = "error"
		}

		result := sarifResult{
			RuleID:  f.RuleID,
			Level:   level,
			Message: sarifMultiformat{Text: f.Message},
		}

		if f.File != "" {
			loc := sarifLocation{
				PhysicalLocation: sarifPhysical{
					ArtifactLocation: sarifArtifact{URI: f.File},
				},
			}
			if f.Line > 0 {
				loc.PhysicalLocation.Region = &sarifRegion{
					StartLine:   f.Line,
					StartColumn: f.Column,
				}
			}
			result.Locations = append(result.Locations, loc)
		}

		results = append(results, result)
	}

	log := sarifLog{
		Schema:  "https://json.schemastore.org/sarif-2.1.0.json",
		Version: "2.1.0",
		Runs: []sarifRun{{
			Tool: sarifTool{
				Driver: sarifDriver{
					Name:  "secure-coding-guard",
					Rules: rules,
				},
			},
			Results: results,
		}},
	}

	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(log)
}

func severityRank(s string) int {
	switch s {
	case "high":
		return 3
	case "medium":
		return 2
	case "low":
		return 1
	default:
		return 0
	}
}
