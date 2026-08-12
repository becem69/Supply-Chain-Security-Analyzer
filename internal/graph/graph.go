package graph

import (
	"fmt"
)

// Package represents a single resolved dependency node in the graph.
// It is keyed uniquely by Name+Version, since npm allows multiple
// versions of the same package to coexist (nested node_modules).
type Package struct {
	Name         string
	Version      string
	Dev          bool
	Direct       bool // true if declared directly in package.json

	Dependencies []*Package // outgoing edges: what this package depends on
	Dependents   []*Package // incoming edges: what depends on this package
}

// Key returns the unique identifier used inside the graph's package map.
func (p *Package) Key() string {
	return p.Name + "@" + p.Version
}

// Graph holds all resolved packages and the edges between them.
type Graph struct {
	Packages map[string]*Package // keyed by "name@version"
}

// NewGraph creates an empty graph.
func NewGraph() *Graph {
	return &Graph{
		Packages: make(map[string]*Package),
	}
}

// AddPackage inserts a package into the graph if not already present,
// and returns the canonical node (existing or newly created). This
// ensures we never create duplicate nodes for the same name+version.
func (g *Graph) AddPackage(name, version string, dev bool) *Package {
	key := name + "@" + version
	if existing, ok := g.Packages[key]; ok {
		// If we've seen this package before but now know it's also a
		// direct or non-dev usage elsewhere, don't downgrade that info.
		if !dev {
			existing.Dev = false
		}
		return existing
	}
	pkg := &Package{
		Name:    name,
		Version: version,
		Dev:     dev,
	}
	g.Packages[key] = pkg
	return pkg
}

// AddEdge links "from" as depending on "to", wiring both the
// Dependencies (outgoing) and Dependents (incoming) sides.
func (g *Graph) AddEdge(from, to *Package) {
	if from == nil || to == nil || from == to {
		return
	}
	for _, existing := range from.Dependencies {
		if existing == to {
			return // edge already exists, avoid duplicates
		}
	}
	from.Dependencies = append(from.Dependencies, to)
	to.Dependents = append(to.Dependents, from)
}

// BlastRadius returns every package that transitively depends on pkg —
// i.e. everything that would be affected if pkg had a vulnerability.
// A visited set guards against cycles (which shouldn't exist in valid
// npm data, but untrusted/malformed lockfiles могут still produce them).
func (g *Graph) BlastRadius(pkg *Package) []*Package {
	visited := make(map[string]bool)
	var result []*Package

	var walk func(p *Package)
	walk = func(p *Package) {
		for _, dependent := range p.Dependents {
			key := dependent.Key()
			if visited[key] {
				continue
			}
			visited[key] = true
			result = append(result, dependent)
			walk(dependent)
		}
	}
	walk(pkg)
	return result
}

// Depth returns how many hops pkg is from the nearest direct dependency.
// Direct dependencies are depth 0. Returns -1 if pkg is unreachable
// from any direct dependency (shouldn't normally happen in valid data).
func (g *Graph) Depth(pkg *Package) int {
	if pkg.Direct {
		return 0
	}

	visited := make(map[string]bool)
	type queueEntry struct {
		pkg   *Package
		depth int
	}
	queue := []queueEntry{}
	for _, p := range g.Packages {
		if p.Direct {
			queue = append(queue, queueEntry{pkg: p, depth: 0})
			visited[p.Key()] = true
		}
	}

	for len(queue) > 0 {
		entry := queue[0]
		queue = queue[1:]

		if entry.pkg == pkg {
			return entry.depth
		}

		for _, dep := range entry.pkg.Dependencies {
			if visited[dep.Key()] {
				continue
			}
			visited[dep.Key()] = true
			queue = append(queue, queueEntry{pkg: dep, depth: entry.depth + 1})
		}
	}

	return -1
}

// String provides a debug-friendly summary of the graph.
func (g *Graph) String() string {
	return fmt.Sprintf("Graph{%d packages}", len(g.Packages))
}
