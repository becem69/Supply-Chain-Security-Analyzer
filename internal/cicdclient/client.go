package cicdclient

import (
	"context"
	"fmt"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials/insecure"

	pb "github.com/becem69/sca-scan/internal/cicdclient/proto"
)

// Finding mirrors the C++ service's Finding message.
type Finding struct {
	FilePath    string
	RuleID      string
	Severity    string
	Description string
	LineHint    int
}

// AnalyzeResult mirrors AnalyzeResponse.
type AnalyzeResult struct {
	Findings         []Finding
	WorkflowsScanned int
}

// Client wraps a gRPC connection to the C++ CI/CD analyzer service.
type Client struct {
	conn *grpc.ClientConn
	rpc  pb.CicdAnalyzerClient
}

// NewClient dials the cicd-analyzer service. addr is host:port,
// e.g. "localhost:50053".
func NewClient(addr string) (*Client, error) {
	conn, err := grpc.NewClient(addr, grpc.WithTransportCredentials(insecure.NewCredentials()))
	if err != nil {
		return nil, fmt.Errorf("dialing cicd-analyzer service at %s: %w", addr, err)
	}
	return &Client{
		conn: conn,
		rpc:  pb.NewCicdAnalyzerClient(conn),
	}, nil
}

// Close releases the underlying gRPC connection.
func (c *Client) Close() error {
	return c.conn.Close()
}

// AnalyzeRepo scans repoPath's .github/workflows directory for
// suspicious CI/CD configuration patterns.
func (c *Client) AnalyzeRepo(ctx context.Context, repoPath string) (*AnalyzeResult, error) {
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()

	resp, err := c.rpc.AnalyzeRepo(ctx, &pb.AnalyzeRequest{RepoPath: repoPath})
	if err != nil {
		return nil, fmt.Errorf("calling AnalyzeRepo: %w", err)
	}

	findings := make([]Finding, 0, len(resp.Findings))
	for _, f := range resp.Findings {
		findings = append(findings, Finding{
			FilePath:    f.FilePath,
			RuleID:      f.RuleId,
			Severity:    f.Severity,
			Description: f.Description,
			LineHint:    int(f.LineHint),
		})
	}

	return &AnalyzeResult{
		Findings:         findings,
		WorkflowsScanned: int(resp.WorkflowsScanned),
	}, nil
}
