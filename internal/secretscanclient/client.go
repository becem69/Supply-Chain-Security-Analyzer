package secretscanclient

import (
	"context"
	"fmt"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials/insecure"

	pb "github.com/becem69/sca-scan/internal/secretscanclient/proto"
)

// Finding mirrors the Rust service's SecretFinding message.
type Finding struct {
	FilePath      string
	LineNumber    int
	RuleID        string
	Severity      string
	RedactedMatch string
	CommitHash    string
	CommitSummary string
	EntropyScore  float64
}

// ScanResult mirrors ScanResponse.
type ScanResult struct {
	Findings       []Finding
	FilesScanned   int
	CommitsScanned int
}

// Client wraps a gRPC connection to the Rust secret-scanner service.
type Client struct {
	conn *grpc.ClientConn
	rpc  pb.SecretScannerClient
}

// NewClient dials the secret-scanner service. addr is host:port,
// e.g. "localhost:50052".
func NewClient(addr string) (*Client, error) {
	conn, err := grpc.NewClient(addr, grpc.WithTransportCredentials(insecure.NewCredentials()))
	if err != nil {
		return nil, fmt.Errorf("dialing secret-scanner service at %s: %w", addr, err)
	}
	return &Client{
		conn: conn,
		rpc:  pb.NewSecretScannerClient(conn),
	}, nil
}

// Close releases the underlying gRPC connection.
func (c *Client) Close() error {
	return c.conn.Close()
}

// ScanRepo scans the given repo path for secrets. includeHistory
// controls whether full git history is walked, which is significantly
// more expensive than a working-tree-only scan.
func (c *Client) ScanRepo(ctx context.Context, repoPath string, includeHistory bool) (*ScanResult, error) {
	// History scanning can legitimately take a while on large repos,
	// so this gets a longer timeout than the typosquat batch call.
	ctx, cancel := context.WithTimeout(ctx, 3*time.Minute)
	defer cancel()

	resp, err := c.rpc.ScanRepo(ctx, &pb.ScanRequest{
		RepoPath:       repoPath,
		IncludeHistory: includeHistory,
	})
	if err != nil {
		return nil, fmt.Errorf("calling ScanRepo: %w", err)
	}

	findings := make([]Finding, 0, len(resp.Findings))
	for _, f := range resp.Findings {
		findings = append(findings, Finding{
			FilePath:      f.FilePath,
			LineNumber:    int(f.LineNumber),
			RuleID:        f.RuleId,
			Severity:      f.Severity,
			RedactedMatch: f.RedactedMatch,
			CommitHash:    f.CommitHash,
			CommitSummary: f.CommitSummary,
			EntropyScore:  f.EntropyScore,
		})
	}

	return &ScanResult{
		Findings:       findings,
		FilesScanned:   int(resp.FilesScanned),
		CommitsScanned: int(resp.CommitsScanned),
	}, nil
}
