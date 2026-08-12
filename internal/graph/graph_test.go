package graph

import (
	"testing"
)

func TestAddPackage_Deduplication(t *testing.T) {
	g := NewGraph()

	p1 := g.AddPackage("express", "4.18.2", false)
	p2 := g.AddPackage("express", "4.18.2", false)

	if p1 != p2 {
		t.Error("expected AddPackage to return the same node for identical name+version")
	}
	if len(g.Packages) != 1 {
		t.Errorf("expected 1 package in graph, got %d", len(g.Packages))
	}
}

func TestAddPackage_DifferentVersionsCoexist(t *testing.T) {
	g := NewGraph()

	p1 := g.AddPackage("lodash", "4.17.21", false)
	p2 := g.AddPackage("lodash", "3.10.1", false)

	if p1 == p2 {
		t.Error("expected different versions of the same package to be distinct nodes")
	}
	if len(g.Packages) != 2 {
		t.Errorf("expected 2 packages in graph, got %d", len(g.Packages))
	}
}

func TestAddPackage_DevFlagDoesNotDowngrade(t *testing.T) {
	g := NewGraph()

	// First seen as a dev dependency...
	p1 := g.AddPackage("jest", "29.0.0", true)
	if !p1.Dev {
		t.Fatal("expected jest to be marked dev on first insert")
	}

	// ...then seen again as a non-dev dependency (e.g. also required
	// by a production package). It should no longer be considered dev-only.
	p2 := g.AddPackage("jest", "29.0.0", false)
	if p1 != p2 {
		t.Fatal("expected same node to be returned")
	}
	if p1.Dev {
		t.Error("expected Dev to be downgraded to false once seen as non-dev")
	}
}

func TestAddEdge_WiresBothDirections(t *testing.T) {
	g := NewGraph()
	a := g.AddPackage("a", "1.0.0", false)
	b := g.AddPackage("b", "1.0.0", false)

	g.AddEdge(a, b)

	if len(a.Dependencies) != 1 || a.Dependencies[0] != b {
		t.Error("expected a.Dependencies to contain b")
	}
	if len(b.Dependents) != 1 || b.Dependents[0] != a {
		t.Error("expected b.Dependents to contain a")
	}
}

func TestAddEdge_NoDuplicateEdges(t *testing.T) {
	g := NewGraph()
	a := g.AddPackage("a", "1.0.0", false)
	b := g.AddPackage("b", "1.0.0", false)

	g.AddEdge(a, b)
	g.AddEdge(a, b) // add the same edge again

	if len(a.Dependencies) != 1 {
		t.Errorf("expected duplicate edge to be ignored, got %d dependencies", len(a.Dependencies))
	}
	if len(b.Dependents) != 1 {
		t.Errorf("expected duplicate edge to be ignored, got %d dependents", len(b.Dependents))
	}
}

func TestAddEdge_IgnoresSelfLoop(t *testing.T) {
	g := NewGraph()
	a := g.AddPackage("a", "1.0.0", false)

	g.AddEdge(a, a)

	if len(a.Dependencies) != 0 {
		t.Error("expected self-loop edge to be ignored")
	}
}

func TestAddEdge_IgnoresNilNodes(t *testing.T) {
	g := NewGraph()
	a := g.AddPackage("a", "1.0.0", false)

	// Should not panic.
	g.AddEdge(a, nil)
	g.AddEdge(nil, a)

	if len(a.Dependencies) != 0 || len(a.Dependents) != 0 {
		t.Error("expected nil edges to be no-ops")
	}
}

// buildChain constructs: app -> a -> b -> c
// where app is a direct dependency and a, b, c are transitive.
func buildChain(t *testing.T) (*Graph, map[string]*Package) {
	t.Helper()
	g := NewGraph()

	app := g.AddPackage("app", "1.0.0", false)
	app.Direct = true
	a := g.AddPackage("a", "1.0.0", false)
	b := g.AddPackage("b", "1.0.0", false)
	c := g.AddPackage("c", "1.0.0", false)

	g.AddEdge(app, a)
	g.AddEdge(a, b)
	g.AddEdge(b, c)

	return g, map[string]*Package{"app": app, "a": a, "b": b, "c": c}
}

func TestDepth_ChainOfDependencies(t *testing.T) {
	_, nodes := buildChain(t)

	tests := []struct {
		name string
		want int
	}{
		{"app", 0},
		{"a", 1},
		{"b", 2},
		{"c", 3},
	}

	g := NewGraph() // rebuild since buildChain returns its own graph
	_ = g
	graph, nodes2 := buildChain(t)
	_ = nodes

	for _, tt := range tests {
		got := graph.Depth(nodes2[tt.name])
		if got != tt.want {
			t.Errorf("Depth(%s) = %d, want %d", tt.name, got, tt.want)
		}
	}
}

func TestDepth_Unreachable(t *testing.T) {
	g := NewGraph()
	// A package that exists in the graph but has no path from any
	// direct dependency (e.g. orphaned data).
	orphan := g.AddPackage("orphan", "1.0.0", false)

	if got := g.Depth(orphan); got != -1 {
		t.Errorf("Depth(orphan) = %d, want -1", got)
	}
}

func TestBlastRadius_TransitiveDependents(t *testing.T) {
	graph, nodes := buildChain(t)

	// c is depended on (transitively) by b, a, and app.
	radius := graph.BlastRadius(nodes["c"])

	got := make(map[string]bool)
	for _, p := range radius {
		got[p.Name] = true
	}

	for _, want := range []string{"b", "a", "app"} {
		if !got[want] {
			t.Errorf("expected %s in blast radius of c, got %v", want, keys(got))
		}
	}
	if len(radius) != 3 {
		t.Errorf("expected exactly 3 packages in blast radius, got %d: %v", len(radius), keys(got))
	}
}

func TestBlastRadius_LeafPackageHasEmptyRadius(t *testing.T) {
	graph, nodes := buildChain(t)

	radius := graph.BlastRadius(nodes["app"])
	if len(radius) != 0 {
		t.Errorf("expected app (nothing depends on it) to have empty blast radius, got %d", len(radius))
	}
}

func TestBlastRadius_DiamondDependencyNoDuplicates(t *testing.T) {
	// Diamond shape: app -> a -> shared, app -> b -> shared
	g := NewGraph()
	app := g.AddPackage("app", "1.0.0", false)
	app.Direct = true
	a := g.AddPackage("a", "1.0.0", false)
	b := g.AddPackage("b", "1.0.0", false)
	shared := g.AddPackage("shared", "1.0.0", false)

	g.AddEdge(app, a)
	g.AddEdge(app, b)
	g.AddEdge(a, shared)
	g.AddEdge(b, shared)

	radius := g.BlastRadius(shared)

	seen := make(map[string]int)
	for _, p := range radius {
		seen[p.Name]++
	}

	if seen["app"] != 1 {
		t.Errorf("expected app to appear exactly once in blast radius (diamond dependency), got %d", seen["app"])
	}
	if len(radius) != 3 { // a, b, app
		t.Errorf("expected 3 unique packages in blast radius, got %d: %v", len(radius), radius)
	}
}

func keys(m map[string]bool) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	return out
}
