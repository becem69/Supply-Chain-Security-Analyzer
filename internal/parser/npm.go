package parser

import (
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
)

const maxPackageJSONSize = 10 * 1024 * 1024 // 10MB hard cap

type PackageJSON struct {
	Name            string            `json:"name"`
	Version         string            `json:"version"`
	Dependencies    map[string]string `json:"dependencies"`
	DevDependencies map[string]string `json:"devDependencies"`
}

func ParsePackageJSON(repoPath string) (*PackageJSON, error) {
	cleanPath, err := safeJoin(repoPath, "package.json")
	if err != nil {
		return nil, fmt.Errorf("invalid repo path: %w", err)
	}

	f, err := os.Open(cleanPath)
	if err != nil {
		return nil, fmt.Errorf("opening package.json: %w", err)
	}
	defer f.Close()

	info, err := f.Stat()
	if err != nil {
		return nil, fmt.Errorf("stat package.json: %w", err)
	}
	if info.Size() > maxPackageJSONSize {
		return nil, fmt.Errorf("package.json exceeds size limit (%d bytes)", info.Size())
	}

	limited := io.LimitReader(f, maxPackageJSONSize)

	var pkg PackageJSON
	dec := json.NewDecoder(limited)
	if err := dec.Decode(&pkg); err != nil {
		return nil, fmt.Errorf("decoding package.json: %w", err)
	}

	if pkg.Name == "" {
		return nil, fmt.Errorf("package.json missing required 'name' field")
	}

	return &pkg, nil
}

func safeJoin(base, file string) (string, error) {
	full := filepath.Join(base, file)
	absBase, err := filepath.Abs(base)
	if err != nil {
		return "", err
	}
	absFull, err := filepath.Abs(full)
	if err != nil {
		return "", err
	}
	if len(absFull) < len(absBase) || absFull[:len(absBase)] != absBase {
		return "", fmt.Errorf("path traversal detected: %s escapes %s", absFull, absBase)
	}
	return absFull, nil
}
