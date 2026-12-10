package scanner

import (
	"encoding/json"
	"fmt"
	"os/exec"
	"path/filepath"
)

// Package represents a Go package discovered in the module.
type Package struct {
	ImportPath string   `json:"ImportPath"`
	Dir        string   `json:"Dir"`
	GoFiles    []string `json:"GoFiles"`
	Name       string   `json:"Name"`
}

// DiscoverPackages uses `go list` to find all packages in the module.
func DiscoverPackages(modulePath string) ([]Package, error) {
	absPath, err := filepath.Abs(modulePath)
	if err != nil {
		return nil, fmt.Errorf("resolving path: %w", err)
	}

	cmd := exec.Command("go", "list", "-json", "./...")
	cmd.Dir = absPath

	out, err := cmd.Output()
	if err != nil {
		return nil, fmt.Errorf("go list: %w", err)
	}

	// go list -json outputs concatenated JSON objects, not an array.
	var packages []Package
	dec := json.NewDecoder(jsonReader(out))
	for dec.More() {
		var pkg Package
		if err := dec.Decode(&pkg); err != nil {
			return nil, fmt.Errorf("decoding package: %w", err)
		}
		packages = append(packages, pkg)
	}

	return packages, nil
}

// jsonReader wraps a byte slice for use with json.Decoder.
func jsonReader(data []byte) *jsonByteReader {
	return &jsonByteReader{data: data}
}

type jsonByteReader struct {
	data []byte
	pos  int
}

func (r *jsonByteReader) Read(p []byte) (int, error) {
	if r.pos >= len(r.data) {
		return 0, fmt.Errorf("EOF")
	}
	n := copy(p, r.data[r.pos:])
	r.pos += n
	return n, nil
}
