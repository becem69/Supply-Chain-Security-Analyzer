package typosquatclient

import (
	"context"
	"fmt"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials/insecure"

	pb "github.com/becem69/sca-scan/internal/typosquatclient/proto"
)

// Finding mirrors the Rust service's Finding message in Go-native form,
// decoupling callers from the generated protobuf types directly.
type Finding struct {
	SuspectedTarget string
	Reason          string
	SimilarityScore float64
}

// CheckResult mirrors CheckResponse.
type CheckResult struct {
	PackageName  string
	IsSuspicious bool
	Findings     []Finding
}

// Client wraps a gRPC connection to the Rust typosquat-detection service.
type Client struct {
	conn *grpc.ClientConn
	rpc  pb.TyposquatDetectorClient
}

// NewClient dials the typosquat service. addr is host:port, e.g. "localhost:50051".
// Uses insecure transport credentials for now — this is an internal
// service-to-service call within the cluster; production should use
// mTLS (a natural fit for the Istio service mesh mentioned earlier).
func NewClient(addr string) (*Client, error) {
	conn, err := grpc.NewClient(addr, grpc.WithTransportCredentials(insecure.NewCredentials()))
	if err != nil {
		return nil, fmt.Errorf("dialing typosquat service at %s: %w", addr, err)
	}
	return &Client{
		conn: conn,
		rpc:  pb.NewTyposquatDetectorClient(conn),
	}, nil
}

// Close releases the underlying gRPC connection.
func (c *Client) Close() error {
	return c.conn.Close()
}

// CheckBatch sends every package name to the Rust service in a single
// gRPC call and returns normalized results.
func (c *Client) CheckBatch(ctx context.Context, packageNames []string) ([]CheckResult, error) {
	ctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()

	resp, err := c.rpc.CheckBatch(ctx, &pb.BatchCheckRequest{PackageNames: packageNames})
	if err != nil {
		return nil, fmt.Errorf("calling CheckBatch: %w", err)
	}

	results := make([]CheckResult, 0, len(resp.Results))
	for _, r := range resp.Results {
		findings := make([]Finding, 0, len(r.Findings))
		for _, f := range r.Findings {
			findings = append(findings, Finding{
				SuspectedTarget: f.SuspectedTarget,
				Reason:          f.Reason,
				SimilarityScore: f.SimilarityScore,
			})
		}
		results = append(results, CheckResult{
			PackageName:  r.PackageName,
			IsSuspicious: r.IsSuspicious,
			Findings:     findings,
		})
	}

	return results, nil
}
