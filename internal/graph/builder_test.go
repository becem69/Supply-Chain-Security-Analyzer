package graph

import (
	"strings"
	"testing"

	"github.com/becem69/sca-scan/internal/parser"
)

func TestBuildFromParsed_SingleVersionFastPath(t *testing.T) {
	pkg := &parser.PackageJSON{
		Name: "app",
		Dependencies: map[string]string{
			"express": "^4.18.2",
		},
	}
	resolved := []*parser.ResolvedDependency{
		{
			Name:         "express",
			Version:      "4.18.2",
			Dependencies: map[string]string{"accepts": "~1.3.8"},
		},
		{
			Name:    "accepts",
			Version: "1.3.8",
		},
	}

	g, err := BuildFromParsed(pkg, resolved)
	if err != nil {
		t.Fatalf("expected no error, got: %v", err)
	}

	express := g.Packages["express@4.18.2"]
	if express == nil {
		t.Fatal("expected express@4.18.2 node in graph")
	}
	if !express.Direct {
		t.Error("expected express to be marked Direct")
	}

	accepts := g.Packages["accepts@1.3.8"]
	if accepts == nil {
		t.Fatal("expected accepts@1.3.8 node in graph")
	}
	if accepts.Direct {
		t.Error("expected accepts to NOT be marked Direct (it's transitive)")
	}

	// Confirm edge was wired: express -> accepts
	found := false
	for _, dep := range express.Dependencies {
		if dep == accepts {
			found = true
		}
	}
	if !found {
		t.Error("expected edge express -> accepts to be wired")
	}
}

func TestBuildFromParsed_MultiVersionConstraintResolution(t *testing.T) {
	// Two versions of "shared" exist in the lockfile. "app" directly
	// requires ^2.0.0, which must resolve to 2.5.0, not 1.0.0.
	pkg := &parser.PackageJSON{
		Name: "app",
		Dependencies: map[string]string{
			"shared": "^2.0.0",
		},
	}
	resolved := []*parser.ResolvedDependency{
		{Name: "shared", Version: "1.0.0"},
		{Name: "shared", Version: "2.5.0"},
	}

	g, err := BuildFromParsed(pkg, resolved)
	if err != nil {
		t.Fatalf("expected no error, got: %v", err)
	}

	if node := g.Packages["shared@2.5.0"]; node == nil || !node.Direct {
		t.Error("expected shared@2.5.0 to be resolved and marked Direct")
	}
	if node := g.Packages["shared@1.0.0"]; node != nil && node.Direct {
		t.Error("expected shared@1.0.0 to NOT be marked Direct")
	}
}

func TestBuildFromParsed_MultiVersionTransitiveEdgePicksCorrectVersion(t *testing.T) {
	// "a" requires shared@^1.0.0, "b" requires shared@^2.0.0.
	// Both versions exist in the lockfile; edges must point to the
	// correct version for each consumer, not just any candidate.
	pkg := &parser.PackageJSON{
		Name: "app",
		Dependencies: map[string]string{
			"a": "1.0.0",
			"b": "1.0.0",
		},
	}
	resolved := []*parser.ResolvedDependency{
		{Name: "a", Version: "1.0.0", Dependencies: map[string]string{"shared": "^1.0.0"}},
		{Name: "b", Version: "1.0.0", Dependencies: map[string]string{"shared": "^2.0.0"}},
		{Name: "shared", Version: "1.5.0"},
		{Name: "shared", Version: "2.5.0"},
	}

	g, err := BuildFromParsed(pkg, resolved)
	if err != nil {
		t.Fatalf("expected no error, got: %v", err)
	}

	a := g.Packages["a@1.0.0"]
	b := g.Packages["b@1.0.0"]
	sharedV1 := g.Packages["shared@1.5.0"]
	sharedV2 := g.Packages["shared@2.5.0"]

	if a == nil || b == nil || sharedV1 == nil || sharedV2 == nil {
		t.Fatal("expected all four nodes to exist in graph")
	}

	if !containsPkg(a.Dependencies, sharedV1) {
		t.Error("expected a -> shared@1.5.0")
	}
	if containsPkg(a.Dependencies, sharedV2) {
		t.Error("did not expect a -> shared@2.5.0")
	}
	if !containsPkg(b.Dependencies, sharedV2) {
		t.Error("expected b -> shared@2.5.0")
	}
	if containsPkg(b.Dependencies, sharedV1) {
		t.Error("did not expect b -> shared@1.5.0")
	}
}

func TestBuildFromParsed_DirectDependencyMissingFromLockfile(t *testing.T) {
	pkg := &parser.PackageJSON{
		Name: "app",
		Dependencies: map[string]string{
			"ghost-package": "^1.0.0",
		},
	}
	resolved := []*parser.ResolvedDependency{} // lockfile has nothing

	_, err := BuildFromParsed(pkg, resolved)
	if err == nil {
		t.Fatal("expected error when direct dependency is missing from lockfile, got nil")
	}
	if !strings.Contains(err.Error(), "ghost-package") {
		t.Errorf("expected error to mention ghost-package, got: %v", err)
	}
}

func TestBuildFromParsed_TransitiveUnresolvableConstraintSkipped(t *testing.T) {
	// "a" declares a transitive dependency on something not present in
	// the lockfile at all. This should NOT fail the whole build.
	pkg := &parser.PackageJSON{
		Name: "app",
		Dependencies: map[string]string{
			"a": "1.0.0",
		},
	}
	resolved := []*parser.ResolvedDependency{
		{Name: "a", Version: "1.0.0", Dependencies: map[string]string{"missing-dep": "^1.0.0"}},
	}

	g, err := BuildFromParsed(pkg, resolved)
	if err != nil {
		t.Fatalf("expected no error (transitive resolution failures should be skipped), got: %v", err)
	}

	a := g.Packages["a@1.0.0"]
	if a == nil {
		t.Fatal("expected a@1.0.0 in graph")
	}
	if len(a.Dependencies) != 0 {
		t.Errorf("expected no edges from a (missing-dep unresolvable), got %d", len(a.Dependencies))
	}
}

func TestBuildFromParsed_NonSemverConstraintFallsBackToFirstCandidate(t *testing.T) {
	// npm allows non-semver constraint strings like git URLs or tags.
	// resolveConstraint should fall back rather than erroring.
	pkg := &parser.PackageJSON{
		Name: "app",
		Dependencies: map[string]string{
			"weird": "git+https://github.com/example/weird.git",
		},
	}
	resolved := []*parser.ResolvedDependency{
		{Name: "weird", Version: "0.0.1-custom"},
	}

	g, err := BuildFromParsed(pkg, resolved)
	if err != nil {
		t.Fatalf("expected no error for non-semver constraint fallback, got: %v", err)
	}
	if node := g.Packages["weird@0.0.1-custom"]; node == nil || !node.Direct {
		t.Error("expected weird@0.0.1-custom to be resolved via fallback and marked Direct")
	}
}

func TestBuildFromParsed_DevDependenciesMarkedDirect(t *testing.T) {
	pkg := &parser.PackageJSON{
		Name: "app",
		DevDependencies: map[string]string{
			"jest": "^29.0.0",
		},
	}
	resolved := []*parser.ResolvedDependency{
		{Name: "jest", Version: "29.0.0", Dev: true},
	}

	g, err := BuildFromParsed(pkg, resolved)
	if err != nil {
		t.Fatalf("expected no error, got: %v", err)
	}

	jest := g.Packages["jest@29.0.0"]
	if jest == nil {
		t.Fatal("expected jest@29.0.0 in graph")
	}
	if !jest.Direct {
		t.Error("expected jest to be marked Direct (declared in devDependencies)")
	}
}

func containsPkg(list []*Package, target *Package) bool {
	for _, p := range list {
		if p == target {
			return true
		}
	}
	return false
}
