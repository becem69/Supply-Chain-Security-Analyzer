package parser

import (
	"encoding/json"
	"fmt"
	"io"
	"os"
)

const maxLockfileSize = 50 * 1024 * 1024 // 50MB — lockfiles are bigger than package.json but still bounded

// lockfileHeader is used to sniff lockfileVersion before full parsing.
type lockfileHeader struct {
	LockfileVersion int `json:"lockfileVersion"`
}

// v1DependencyEntry represents a single entry in npm v1's nested tree.
type v1DependencyEntry struct {
	Version      string                        `json:"version"`
	Resolved     string                         `json:"resolved"`
	Requires     map[string]string              `json:"requires"`
	Dependencies map[string]*v1DependencyEntry  `json:"dependencies"`
	Dev          bool                           `json:"dev"`
}

type lockfileV1 struct {
	LockfileVersion int                            `json:"lockfileVersion"`
	Dependencies    map[string]*v1DependencyEntry  `json:"dependencies"`
}

// v2PackageEntry represents a single entry in npm v2/v3's flat "packages" map.
type v2PackageEntry struct {
	Version      string            `json:"version"`
	Resolved     string            `json:"resolved"`
	Dependencies map[string]string `json:"dependencies"`
	Dev          bool              `json:"dev"`
}

type lockfileV2 struct {
	LockfileVersion int                        `json:"lockfileVersion"`
	Packages        map[string]*v2PackageEntry `json:"packages"`
}

// ResolvedDependency is the normalized representation used downstream,
// regardless of which lockfile version produced it.
type ResolvedDependency struct {
	Name         string
	Version      string
	Resolved     string // tarball URL — useful later for integrity checks
	Dev          bool
	Dependencies map[string]string // name -> version constraint, for graph edges
}

// ParseLockfile reads package-lock.json, detects its version, and returns
// a normalized dependency list regardless of format.
func ParseLockfile(repoPath string) ([]*ResolvedDependency, error) {
	cleanPath, err := safeJoin(repoPath, "package-lock.json")
	if err != nil {
		return nil, fmt.Errorf("invalid repo path: %w", err)
	}

	f, err := os.Open(cleanPath)
	if err != nil {
		return nil, fmt.Errorf("opening package-lock.json: %w", err)
	}
	defer f.Close()

	info, err := f.Stat()
	if err != nil {
		return nil, fmt.Errorf("stat package-lock.json: %w", err)
	}
	if info.Size() > maxLockfileSize {
		return nil, fmt.Errorf("package-lock.json exceeds size limit (%d bytes)", info.Size())
	}

	// Read once into memory (bounded by the size check above) so we can
	// sniff the version, then decode fully into the right struct.
	raw, err := io.ReadAll(io.LimitReader(f, maxLockfileSize))
	if err != nil {
		return nil, fmt.Errorf("reading package-lock.json: %w", err)
	}

	var header lockfileHeader
	if err := json.Unmarshal(raw, &header); err != nil {
		return nil, fmt.Errorf("decoding lockfile header: %w", err)
	}

	switch header.LockfileVersion {
	case 1:
		return parseLockfileV1(raw)
	case 2, 3:
		return parseLockfileV2(raw)
	case 0:
		return nil, fmt.Errorf("lockfile missing or invalid 'lockfileVersion' field")
	default:
		return nil, fmt.Errorf("unsupported lockfileVersion: %d", header.LockfileVersion)
	}
}

func parseLockfileV1(raw []byte) ([]*ResolvedDependency, error) {
	var lf lockfileV1
	if err := json.Unmarshal(raw, &lf); err != nil {
		return nil, fmt.Errorf("decoding v1 lockfile: %w", err)
	}

	var deps []*ResolvedDependency
	flattenV1(lf.Dependencies, &deps, make(map[string]bool))
	return deps, nil
}

// flattenV1 recursively walks the nested v1 tree into a flat list.
// visited guards against pathological/cyclic structures causing infinite recursion.
func flattenV1(tree map[string]*v1DependencyEntry, out *[]*ResolvedDependency, visited map[string]bool) {
	for name, entry := range tree {
		key := name + "@" + entry.Version
		if visited[key] {
			continue // avoid reprocessing/cycles
		}
		visited[key] = true

		*out = append(*out, &ResolvedDependency{
			Name:         name,
			Version:      entry.Version,
			Resolved:     entry.Resolved,
			Dev:          entry.Dev,
			Dependencies: entry.Requires,
		})

		if entry.Dependencies != nil {
			flattenV1(entry.Dependencies, out, visited)
		}
	}
}

func parseLockfileV2(raw []byte) ([]*ResolvedDependency, error) {
	var lf lockfileV2
	if err := json.Unmarshal(raw, &lf); err != nil {
		return nil, fmt.Errorf("decoding v2/v3 lockfile: %w", err)
	}

	var deps []*ResolvedDependency
	for path, entry := range lf.Packages {
		if path == "" {
			continue // root package entry, not a dependency
		}
		name := packageNameFromPath(path)
		if name == "" {
			continue
		}
		deps = append(deps, &ResolvedDependency{
			Name:         name,
			Version:      entry.Version,
			Resolved:     entry.Resolved,
			Dev:          entry.Dev,
			Dependencies: entry.Dependencies,
		})
	}
	return deps, nil
}

// packageNameFromPath extracts a package name from a "packages" key like
// "node_modules/express" or scoped "node_modules/@scope/name".
func packageNameFromPath(path string) string {
	const prefix = "node_modules/"
	idx := lastIndexPrefix(path, prefix)
	if idx == -1 {
		return ""
	}
	return path[idx+len(prefix):]
}

func lastIndexPrefix(s, prefix string) int {
	last := -1
	for i := 0; i+len(prefix) <= len(s); i++ {
		if s[i:i+len(prefix)] == prefix {
			last = i
		}
	}
	return last
}
