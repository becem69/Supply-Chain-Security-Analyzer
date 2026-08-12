package graph

import (
	"fmt"

	"github.com/Masterminds/semver/v3"

	"github.com/becem69/sca-scan/internal/parser"
)

// BuildFromParsed constructs a Graph from the outputs of the npm parsers:
// pkg (package.json) declares direct dependencies with version constraints,
// resolved (package-lock.json) provides exact resolved versions and their
// own transitive constraints.
func BuildFromParsed(pkg *parser.PackageJSON, resolved []*parser.ResolvedDependency) (*Graph, error) {
	g := NewGraph()

	// Index resolved deps by name -> list of versions actually present,
	// since multiple versions of the same package can coexist.
	byName := make(map[string][]*parser.ResolvedDependency)
	for _, r := range resolved {
		byName[r.Name] = append(byName[r.Name], r)
	}

	// Step 1: add every resolved dependency as a graph node.
	nodeByKey := make(map[string]*Package) // "name@version" -> node
	for _, r := range resolved {
		node := g.AddPackage(r.Name, r.Version, r.Dev)
		nodeByKey[node.Key()] = node
	}

	// Step 2: mark direct dependencies (from package.json) using
	// constraint-aware resolution against the actual lockfile versions.
	markDirect := func(constraints map[string]string) error {
		for name, constraint := range constraints {
			resolvedVersion, err := resolveConstraint(name, constraint, byName)
			if err != nil {
				// A direct dependency declared in package.json but missing
				// from the lockfile is a real inconsistency worth surfacing,
				// not silently ignoring — could indicate a tampered/stale lockfile.
				return fmt.Errorf("resolving direct dependency %s@%s: %w", name, constraint, err)
			}
			node := g.AddPackage(name, resolvedVersion, false)
			node.Direct = true
		}
		return nil
	}

	if err := markDirect(pkg.Dependencies); err != nil {
		return nil, err
	}
	if err := markDirect(pkg.DevDependencies); err != nil {
		return nil, err
	}

	// Step 3: wire edges for every resolved package's own dependencies.
	for _, r := range resolved {
		fromKey := r.Name + "@" + r.Version
		from := nodeByKey[fromKey]
		if from == nil {
			continue
		}
		for depName, depConstraint := range r.Dependencies {
			depVersion, err := resolveConstraint(depName, depConstraint, byName)
			if err != nil {
				// Unresolvable transitive constraint — skip rather than fail
				// the whole build; this can legitimately happen with optional
				// peer dependencies. Downstream reporting can flag it separately.
				continue
			}
			to := g.AddPackage(depName, depVersion, false)
			g.AddEdge(from, to)
		}
	}

	return g, nil
}

// resolveConstraint finds which actually-resolved version of a package
// satisfies the given semver constraint string. If exactly one resolved
// version exists for that name, it's returned directly (covers the
// common case without needing constraint parsing at all). If multiple
// versions exist, the constraint is used to pick the matching one.
func resolveConstraint(name, constraintStr string, byName map[string][]*parser.ResolvedDependency) (string, error) {
	candidates, ok := byName[name]
	if !ok || len(candidates) == 0 {
		return "", fmt.Errorf("no resolved version found for %s", name)
	}

	if len(candidates) == 1 {
		return candidates[0].Version, nil
	}

	constraint, err := semver.NewConstraint(constraintStr)
	if err != nil {
		// Some npm constraint strings (git URLs, "file:" paths, "*", tags
		// like "latest") aren't valid semver ranges. Fall back to the
		// first candidate rather than failing the whole graph build.
		return candidates[0].Version, nil
	}

	for _, c := range candidates {
		v, err := semver.NewVersion(c.Version)
		if err != nil {
			continue
		}
		if constraint.Check(v) {
			return c.Version, nil
		}
	}

	return "", fmt.Errorf("no version of %s satisfies constraint %s", name, constraintStr)
}
