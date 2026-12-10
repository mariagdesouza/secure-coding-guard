package main

import (
	"flag"
	"fmt"
	"os"

	"github.com/mariadesouza/secure-coding-guard/internal/manifest"
	"github.com/mariadesouza/secure-coding-guard/internal/report"
	"github.com/mariadesouza/secure-coding-guard/internal/scanner"
)

func main() {
	var (
		path       string
		configPath string
		format     string
		output     string
		stage      string
		verbose    bool
	)

	flag.StringVar(&path, "path", ".", "path to the Go module to scan")
	flag.StringVar(&configPath, "config", ".security/rules.yaml", "path to the rules manifest")
	flag.StringVar(&format, "format", "text", "output format: text, json, sarif")
	flag.StringVar(&output, "output", "", "write report to file (default: stdout)")
	flag.StringVar(&stage, "stage", "all", "which stage to run: pre-commit, ci, all")
	flag.BoolVar(&verbose, "verbose", false, "print tool output as it runs")
	flag.Parse()

	// Load the manifest.
	m, err := manifest.Load(configPath)
	if err != nil {
		fmt.Fprintf(os.Stderr, "error: loading manifest: %v\n", err)
		os.Exit(1)
	}

	// Discover Go packages.
	packages, err := scanner.DiscoverPackages(path)
	if err != nil {
		fmt.Fprintf(os.Stderr, "error: discovering packages: %v\n", err)
		os.Exit(1)
	}

	if verbose {
		fmt.Fprintf(os.Stderr, "found %d packages in %s\n", len(packages), path)
	}

	// Run scans.
	s := scanner.New(m, scanner.Options{
		Path:    path,
		Stage:   stage,
		Verbose: verbose,
	})

	findings, err := s.Run(packages)
	if err != nil {
		fmt.Fprintf(os.Stderr, "error: running scan: %v\n", err)
		os.Exit(1)
	}

	// Apply suppressions.
	findings = scanner.ApplySuppressions(findings)

	// Write report.
	var w *os.File
	if output != "" {
		w, err = os.Create(output)
		if err != nil {
			fmt.Fprintf(os.Stderr, "error: creating output file: %v\n", err)
			os.Exit(1)
		}
		defer w.Close()
	} else {
		w = os.Stdout
	}

	if err := report.Write(w, findings, format, m); err != nil {
		fmt.Fprintf(os.Stderr, "error: writing report: %v\n", err)
		os.Exit(1)
	}

	// Exit non-zero if any blocking findings.
	for _, f := range findings {
		if f.Gate == "block" {
			os.Exit(1)
		}
	}
}
