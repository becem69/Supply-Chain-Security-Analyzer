package parser

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestParsePackageJSON_Valid(t *testing.T) {
	dir := t.TempDir()
	writeFile(t, dir, "package.json", `{
		"name": "test-app",
		"version": "1.0.0",
		"dependencies": {"express": "^4.18.2"},
		"devDependencies": {"jest": "^29.0.0"}
	}`)

	pkg, err := ParsePackageJSON(dir)
	if err != nil {
		t.Fatalf("expected no error, got: %v", err)
	}
	if pkg.Name != "test-app" {
		t.Errorf("expected name 'test-app', got '%s'", pkg.Name)
	}
	if pkg.Dependencies["express"] != "^4.18.2" {
		t.Errorf("expected express dependency, got '%s'", pkg.Dependencies["express"])
	}
}

func TestParsePackageJSON_MissingName(t *testing.T) {
	dir := t.TempDir()
	writeFile(t, dir, "package.json", `{"version": "1.0.0"}`)

	_, err := ParsePackageJSON(dir)
	if err == nil {
		t.Fatal("expected error for missing name field, got nil")
	}
	if !strings.Contains(err.Error(), "missing required 'name'") {
		t.Errorf("unexpected error message: %v", err)
	}
}

func TestParsePackageJSON_MalformedJSON(t *testing.T) {
	dir := t.TempDir()
	writeFile(t, dir, "package.json", `{"name": "broken", "dependencies": {`) // truncated/invalid

	_, err := ParsePackageJSON(dir)
	if err == nil {
		t.Fatal("expected error for malformed JSON, got nil")
	}
	if !strings.Contains(err.Error(), "decoding package.json") {
		t.Errorf("unexpected error message: %v", err)
	}
}

func TestParsePackageJSON_MissingFile(t *testing.T) {
	dir := t.TempDir() // empty, no package.json written

	_, err := ParsePackageJSON(dir)
	if err == nil {
		t.Fatal("expected error for missing file, got nil")
	}
	if !strings.Contains(err.Error(), "opening package.json") {
		t.Errorf("unexpected error message: %v", err)
	}
}

func TestParsePackageJSON_OversizedFile(t *testing.T) {
	dir := t.TempDir()

	// Build a payload larger than maxPackageJSONSize to confirm the
	// size guard rejects it before attempting to decode.
	huge := `{"name": "` + strings.Repeat("a", maxPackageJSONSize+1024) + `"}`
	writeFile(t, dir, "package.json", huge)

	_, err := ParsePackageJSON(dir)
	if err == nil {
		t.Fatal("expected error for oversized file, got nil")
	}
	if !strings.Contains(err.Error(), "exceeds size limit") {
		t.Errorf("unexpected error message: %v", err)
	}
}

func TestSafeJoin_PathTraversalBlocked(t *testing.T) {
	dir := t.TempDir()

	// Simulate an attacker-controlled repoPath trying to escape the
	// intended base directory via traversal sequences.
	maliciousPath := filepath.Join(dir, "..", "..", "etc")

	_, err := safeJoin(dir, "../../etc/passwd")
	_ = maliciousPath // kept for readability of intent above

	if err == nil {
		t.Fatal("expected path traversal to be blocked, got nil error")
	}
	if !strings.Contains(err.Error(), "path traversal detected") {
		t.Errorf("unexpected error message: %v", err)
	}
}

func TestSafeJoin_ValidPathAllowed(t *testing.T) {
	dir := t.TempDir()

	got, err := safeJoin(dir, "package.json")
	if err != nil {
		t.Fatalf("expected no error for valid path, got: %v", err)
	}
	want, _ := filepath.Abs(filepath.Join(dir, "package.json"))
	if got != want {
		t.Errorf("expected %s, got %s", want, got)
	}
}

// writeFile is a test helper that writes content to base/name.
func writeFile(t *testing.T, base, name, content string) {
	t.Helper()
	path := filepath.Join(base, name)
	if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
		t.Fatalf("failed to write test file: %v", err)
	}
}
