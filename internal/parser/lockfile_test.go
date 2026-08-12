package parser

import (
	"strings"
	"testing"
)

func TestParseLockfile_V1(t *testing.T) {
	dir := t.TempDir()
	writeFile(t, dir, "package-lock.json", `{
		"lockfileVersion": 1,
		"dependencies": {
			"express": {
				"version": "4.18.2",
				"resolved": "https://registry.npmjs.org/express/-/express-4.18.2.tgz",
				"requires": { "accepts": "~1.3.8" },
				"dependencies": {
					"accepts": {
						"version": "1.3.8",
						"resolved": "https://registry.npmjs.org/accepts/-/accepts-1.3.8.tgz"
					}
				}
			},
			"jest": {
				"version": "29.0.0",
				"dev": true
			}
		}
	}`)

	deps, err := ParseLockfile(dir)
	if err != nil {
		t.Fatalf("expected no error, got: %v", err)
	}

	byName := indexByName(deps)

	express, ok := byName["express"]
	if !ok {
		t.Fatal("expected express in parsed deps")
	}
	if express.Version != "4.18.2" {
		t.Errorf("expected express version 4.18.2, got %s", express.Version)
	}
	if express.Dependencies["accepts"] != "~1.3.8" {
		t.Errorf("expected express to require accepts ~1.3.8, got %v", express.Dependencies)
	}

	accepts, ok := byName["accepts"]
	if !ok {
		t.Fatal("expected nested dependency accepts to be flattened into results")
	}
	if accepts.Version != "1.3.8" {
		t.Errorf("expected accepts version 1.3.8, got %s", accepts.Version)
	}

	jest, ok := byName["jest"]
	if !ok {
		t.Fatal("expected jest in parsed deps")
	}
	if !jest.Dev {
		t.Error("expected jest to be marked as dev dependency")
	}
}

func TestParseLockfile_V3(t *testing.T) {
	dir := t.TempDir()
	writeFile(t, dir, "package-lock.json", `{
		"lockfileVersion": 3,
		"packages": {
			"": { "name": "sample-app", "version": "1.0.0" },
			"node_modules/express": {
				"version": "4.18.2",
				"resolved": "https://registry.npmjs.org/express/-/express-4.18.2.tgz",
				"dependencies": { "accepts": "~1.3.8" }
			},
			"node_modules/@scope/pkg": {
				"version": "2.0.0"
			},
			"node_modules/express/node_modules/nested-dep": {
				"version": "1.0.0"
			}
		}
	}`)

	deps, err := ParseLockfile(dir)
	if err != nil {
		t.Fatalf("expected no error, got: %v", err)
	}

	byName := indexByName(deps)

	express, ok := byName["express"]
	if !ok {
		t.Fatal("expected express in parsed deps")
	}
	if express.Version != "4.18.2" {
		t.Errorf("expected express version 4.18.2, got %s", express.Version)
	}

	scoped, ok := byName["@scope/pkg"]
	if !ok {
		t.Fatal("expected scoped package @scope/pkg to be parsed correctly")
	}
	if scoped.Version != "2.0.0" {
		t.Errorf("expected @scope/pkg version 2.0.0, got %s", scoped.Version)
	}

	nested, ok := byName["nested-dep"]
	if !ok {
		t.Fatal("expected nested node_modules path to resolve to its own package name")
	}
	if nested.Version != "1.0.0" {
		t.Errorf("expected nested-dep version 1.0.0, got %s", nested.Version)
	}

	// The root package entry (key "") must not appear as a dependency.
	if _, ok := byName["sample-app"]; ok {
		t.Error("root package entry should not be included as a dependency")
	}
}

func TestParseLockfile_UnsupportedVersion(t *testing.T) {
	dir := t.TempDir()
	writeFile(t, dir, "package-lock.json", `{"lockfileVersion": 99, "packages": {}}`)

	_, err := ParseLockfile(dir)
	if err == nil {
		t.Fatal("expected error for unsupported lockfileVersion, got nil")
	}
	if !strings.Contains(err.Error(), "unsupported lockfileVersion") {
		t.Errorf("unexpected error message: %v", err)
	}
}

func TestParseLockfile_MissingVersionField(t *testing.T) {
	dir := t.TempDir()
	writeFile(t, dir, "package-lock.json", `{"packages": {}}`)

	_, err := ParseLockfile(dir)
	if err == nil {
		t.Fatal("expected error for missing lockfileVersion, got nil")
	}
	if !strings.Contains(err.Error(), "missing or invalid 'lockfileVersion'") {
		t.Errorf("unexpected error message: %v", err)
	}
}

func TestParseLockfile_MalformedJSON(t *testing.T) {
	dir := t.TempDir()
	writeFile(t, dir, "package-lock.json", `{"lockfileVersion": 3, "packages": {`)

	_, err := ParseLockfile(dir)
	if err == nil {
		t.Fatal("expected error for malformed JSON, got nil")
	}
}

func TestParseLockfile_MissingFile(t *testing.T) {
	dir := t.TempDir() // no lockfile written

	_, err := ParseLockfile(dir)
	if err == nil {
		t.Fatal("expected error for missing file, got nil")
	}
	if !strings.Contains(err.Error(), "opening package-lock.json") {
		t.Errorf("unexpected error message: %v", err)
	}
}

func TestParseLockfile_OversizedFile(t *testing.T) {
	dir := t.TempDir()
	huge := `{"lockfileVersion": 3, "packages": {"` + strings.Repeat("a", maxLockfileSize+1024) + `": {}}}`
	writeFile(t, dir, "package-lock.json", huge)

	_, err := ParseLockfile(dir)
	if err == nil {
		t.Fatal("expected error for oversized lockfile, got nil")
	}
	if !strings.Contains(err.Error(), "exceeds size limit") {
		t.Errorf("unexpected error message: %v", err)
	}
}

func TestFlattenV1_CycleGuard(t *testing.T) {
	// Simulate a pathological/cyclic structure: entry references itself.
	// This can't happen via normal JSON unmarshaling (no true cycles in
	// a tree-shaped JSON document), but a malicious file can still
	// duplicate the same name+version at multiple nesting levels, which
	// is what the visited map actually guards against in practice.
	tree := map[string]*v1DependencyEntry{
		"a": {
			Version: "1.0.0",
			Dependencies: map[string]*v1DependencyEntry{
				"a": {Version: "1.0.0"}, // same name+version repeated
			},
		},
	}

	var deps []*ResolvedDependency
	visited := make(map[string]bool)
	flattenV1(tree, &deps, visited)

	if len(deps) != 1 {
		t.Errorf("expected duplicate name+version to be deduplicated, got %d entries", len(deps))
	}
}

func indexByName(deps []*ResolvedDependency) map[string]*ResolvedDependency {
	m := make(map[string]*ResolvedDependency)
	for _, d := range deps {
		m[d.Name] = d
	}
	return m
}
