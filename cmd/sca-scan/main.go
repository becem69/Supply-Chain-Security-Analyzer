package main

import (
	"context"
	"fmt"
	"os"
	"time"

	"github.com/becem69/sca-scan/internal/cicdclient"
	"github.com/becem69/sca-scan/internal/graph"
	"github.com/becem69/sca-scan/internal/parser"
	"github.com/becem69/sca-scan/internal/report"
	"github.com/becem69/sca-scan/internal/secretscanclient"
	"github.com/becem69/sca-scan/internal/typosquatclient"
	"github.com/becem69/sca-scan/internal/vuln"
)

func main() {
	repoPath := "testdata/sample-repo"
	if len(os.Args) > 1 {
		repoPath = os.Args[1]
	}

	if err := run(repoPath); err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		os.Exit(1)
	}
}

func run(repoPath string) error {
	pkg, err := parser.ParsePackageJSON(repoPath)
	if err != nil {
		return fmt.Errorf("parsing package.json: %w", err)
	}

	resolved, err := parser.ParseLockfile(repoPath)
	if err != nil {
		return fmt.Errorf("parsing package-lock.json: %w", err)
	}

	g, err := graph.BuildFromParsed(pkg, resolved)
	if err != nil {
		return fmt.Errorf("building dependency graph: %w", err)
	}

	var queries []vuln.PackageQuery
	var packageNames []string
	for _, p := range g.Packages {
		queries = append(queries, vuln.PackageQuery{
			Name:      p.Name,
			Version:   p.Version,
			Ecosystem: "npm",
		})
		packageNames = append(packageNames, p.Name)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()

	scanner := vuln.NewScanner()
	results, err := scanner.ScanBatch(ctx, queries)
	if err != nil {
		return fmt.Errorf("scanning for vulnerabilities: %w", err)
	}
	if err := scanner.EnrichResults(ctx, results); err != nil {
		return fmt.Errorf("enriching vulnerability details: %w", err)
	}

	// Typosquat check against the Rust service. Failure here is
	// reported as a warning but doesn't abort the whole scan.
	typosquatFindings, err := runTyposquatCheck(ctx, packageNames)
	if err != nil {
		fmt.Fprintf(os.Stderr, "warning: typosquat check unavailable: %v\n", err)
	}

	// Secret scanning against the Rust service. Same graceful-degradation
	// pattern as the typosquat check.
	secretResult, err := runSecretScan(ctx, repoPath)
	if err != nil {
		fmt.Fprintf(os.Stderr, "warning: secret scan unavailable: %v\n", err)
	}

	// CI/CD pipeline analysis against the C++ service. Same pattern.
	cicdResult, err := runCicdCheck(ctx, repoPath)
	if err != nil {
		fmt.Fprintf(os.Stderr, "warning: CI/CD analysis unavailable: %v\n", err)
	}

	findings := report.BuildFindings(g, results)
	report.WriteText(os.Stdout, findings, len(queries))

	if len(typosquatFindings) > 0 {
		fmt.Println("\nPotential Typosquatting / Name Confusion")
		fmt.Println("==========================================")
		for _, tf := range typosquatFindings {
			for _, f := range tf.Findings {
				fmt.Printf("  %s resembles %s (%s, score %.2f)\n",
					tf.PackageName, f.SuspectedTarget, f.Reason, f.SimilarityScore)
			}
		}
	}

	if secretResult != nil && len(secretResult.Findings) > 0 {
		fmt.Printf("\nSecrets Detected (%d file(s), %d commit(s) scanned)\n",
			secretResult.FilesScanned, secretResult.CommitsScanned)
		fmt.Println("====================================================")
		for _, f := range secretResult.Findings {
			location := fmt.Sprintf("%s:%d", f.FilePath, f.LineNumber)
			if f.CommitHash != "" {
				commitShort := f.CommitHash
				if len(commitShort) > 8 {
					commitShort = commitShort[:8]
				}
				location += fmt.Sprintf(" (commit %s: %s)", commitShort, f.CommitSummary)
			}
			fmt.Printf("  [%s] %s: %s (%s)\n", f.Severity, f.RuleID, f.RedactedMatch, location)
		}
	}

	if cicdResult != nil && len(cicdResult.Findings) > 0 {
		fmt.Printf("\nCI/CD Pipeline Findings (%d workflow(s) scanned)\n", cicdResult.WorkflowsScanned)
		fmt.Println("====================================================")
		for _, f := range cicdResult.Findings {
			fmt.Printf("  [%s] %s (%s): %s\n", f.Severity, f.RuleID, f.FilePath, f.Description)
		}
	}

	return nil
}

// runTyposquatCheck connects to the Rust typosquat-detection gRPC
// service and returns only the packages flagged as suspicious.
func runTyposquatCheck(ctx context.Context, packageNames []string) ([]typosquatclient.CheckResult, error) {
	addr := getEnvOrDefault("TYPOSQUAT_SERVICE_ADDR", "localhost:50051")

	client, err := typosquatclient.NewClient(addr)
	if err != nil {
		return nil, err
	}
	defer client.Close()

	results, err := client.CheckBatch(ctx, packageNames)
	if err != nil {
		return nil, err
	}

	var suspicious []typosquatclient.CheckResult
	for _, r := range results {
		if r.IsSuspicious {
			suspicious = append(suspicious, r)
		}
	}
	return suspicious, nil
}

// runSecretScan connects to the Rust secret-scanner gRPC service and
// scans both the working tree and full git history of repoPath.
func runSecretScan(ctx context.Context, repoPath string) (*secretscanclient.ScanResult, error) {
	addr := getEnvOrDefault("SECRET_SCANNER_SERVICE_ADDR", "localhost:50052")

	client, err := secretscanclient.NewClient(addr)
	if err != nil {
		return nil, err
	}
	defer client.Close()

	return client.ScanRepo(ctx, repoPath, true) // include_history = true
}

// runCicdCheck connects to the C++ CI/CD analyzer gRPC service and
// scans repoPath's .github/workflows directory for suspicious patterns.
func runCicdCheck(ctx context.Context, repoPath string) (*cicdclient.AnalyzeResult, error) {
	addr := getEnvOrDefault("CICD_ANALYZER_SERVICE_ADDR", "localhost:50053")

	client, err := cicdclient.NewClient(addr)
	if err != nil {
		return nil, err
	}
	defer client.Close()

	return client.AnalyzeRepo(ctx, repoPath)
}

// getEnvOrDefault returns the value of the named environment variable,
// or fallback if it's unset. Keeps local (non-container) runs working
// unchanged while allowing Docker Compose / Kubernetes to override each
// service address via env vars, since "localhost" only resolves to the
// other services when everything runs in the same network namespace.
func getEnvOrDefault(key, fallback string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return fallback
}
