package report

import (
	"fmt"
	"io"
	"sort"
	"strings"

	"github.com/becem69/sca-scan/internal/graph"
	"github.com/becem69/sca-scan/internal/vuln"
)

// Finding pairs a graph package with whatever vulnerabilities OSV found for it.
type Finding struct {
	Package         *graph.Package
	Vulnerabilities []vuln.Vulnerability
	Depth           int
	BlastRadius     int
}

// BuildFindings joins graph nodes with scan results by name+version,
// and enriches each with depth and blast-radius metrics from the graph.
func BuildFindings(g *graph.Graph, results []vuln.ScanResult) []Finding {
	vulnsByKey := make(map[string][]vuln.Vulnerability)
	for _, r := range results {
		if len(r.Vulnerabilities) == 0 {
			continue
		}
		key := r.Package.Name + "@" + r.Package.Version
		vulnsByKey[key] = r.Vulnerabilities
	}

	var findings []Finding
	for key, vulns := range vulnsByKey {
		pkg, ok := g.Packages[key]
		if !ok {
			continue // shouldn't happen if results came from this graph, but don't crash if it does
		}
		findings = append(findings, Finding{
			Package:         pkg,
			Vulnerabilities: vulns,
			Depth:           g.Depth(pkg),
			BlastRadius:     len(g.BlastRadius(pkg)),
		})
	}

	// Sort by blast radius descending, then name — surfaces the
	// highest-impact vulnerabilities first rather than arbitrary map order.
	sort.Slice(findings, func(i, j int) bool {
		if findings[i].BlastRadius != findings[j].BlastRadius {
			return findings[i].BlastRadius > findings[j].BlastRadius
		}
		return findings[i].Package.Name < findings[j].Package.Name
	})

	return findings
}

// WriteText renders findings as a plain-text report to w.
func WriteText(w io.Writer, findings []Finding, totalScanned int) {
	fmt.Fprintf(w, "Supply Chain Security Report\n")
	fmt.Fprintf(w, "=============================\n")
	fmt.Fprintf(w, "Packages scanned: %d\n", totalScanned)
	fmt.Fprintf(w, "Vulnerable packages found: %d\n\n", len(findings))

	if len(findings) == 0 {
		fmt.Fprintf(w, "No known vulnerabilities found.\n")
		return
	}

	for _, f := range findings {
		directLabel := "transitive"
		if f.Package.Direct {
			directLabel = "direct"
		}
		fmt.Fprintf(w, "%s@%s (%s, depth %d, affects %d dependent package(s))\n",
			f.Package.Name, f.Package.Version, directLabel, f.Depth, f.BlastRadius)

		for _, v := range f.Vulnerabilities {
			fmt.Fprintf(w, "  - %s: %s\n", v.ID, truncate(v.Summary, 100))
			if len(v.Aliases) > 0 {
				fmt.Fprintf(w, "    aliases: %s\n", strings.Join(v.Aliases, ", "))
			}
			if v.FixedIn != "" {
				fmt.Fprintf(w, "    fixed in: %s\n", v.FixedIn)
			} else {
				fmt.Fprintf(w, "    fixed in: (no fix available yet)\n")
			}
		}
		fmt.Fprintln(w)
	}
}

func truncate(s string, max int) string {
	if len(s) <= max {
		return s
	}
	return s[:max] + "..."
}
