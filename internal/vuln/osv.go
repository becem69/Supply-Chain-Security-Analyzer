package vuln

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"math/rand"
	"net/http"
	"time"
)

const (
	defaultOSVBatchURL  = "https://api.osv.dev/v1/querybatch"
	defaultOSVDetailURL = "https://api.osv.dev/v1/vulns"
	osvBatchMaxSize     = 1000 // OSV's documented per-request query cap
	maxRetries          = 4
	baseBackoff         = 500 * time.Millisecond
	requestTimeout      = 30 * time.Second
)

// PackageQuery identifies a single package+version to check.
type PackageQuery struct {
	Name      string
	Version   string
	Ecosystem string // e.g. "npm"; defaults to "npm" if empty
}

// Vulnerability is a normalized representation of an OSV finding.
type Vulnerability struct {
	ID      string
	Summary string
	Aliases []string // cross-references, e.g. CVE IDs for a GHSA entry
	FixedIn string   // best-effort: first "fixed" version found in affected ranges
}

// ScanResult pairs a queried package with whatever vulnerabilities were found.
type ScanResult struct {
	Package         PackageQuery
	Vulnerabilities []Vulnerability
}

// osvQuery / osvBatchRequest / osvBatchResponse mirror OSV's querybatch API shape.
type osvQuery struct {
	Package osvPackage `json:"package"`
	Version string     `json:"version"`
}

type osvPackage struct {
	Name      string `json:"name"`
	Ecosystem string `json:"ecosystem"`
}

type osvBatchRequest struct {
	Queries []osvQuery `json:"queries"`
}

type osvBatchResponse struct {
	Results []struct {
		Vulns []osvVuln `json:"vulns"`
	} `json:"results"`
}

type osvVuln struct {
	ID       string        `json:"id"`
	Summary  string        `json:"summary"`
	Aliases  []string      `json:"aliases"`
	Affected []osvAffected `json:"affected"`
}

type osvAffected struct {
	Ranges []osvRange `json:"ranges"`
}

type osvRange struct {
	Events []osvEvent `json:"events"`
}

type osvEvent struct {
	Fixed string `json:"fixed,omitempty"`
}

// Scanner wraps an HTTP client for querying OSV. baseURL and
// detailBaseURL are fields (not hardcoded consts) specifically so
// tests can point them at a local httptest.Server instead of the
// real OSV endpoints.
type Scanner struct {
	client        *http.Client
	baseURL       string
	detailBaseURL string
}

// NewScanner creates a Scanner pointed at the real OSV API.
func NewScanner() *Scanner {
	return &Scanner{
		client:        &http.Client{Timeout: requestTimeout},
		baseURL:       defaultOSVBatchURL,
		detailBaseURL: defaultOSVDetailURL,
	}
}

// ScanBatch checks all given packages against OSV, automatically
// chunking into batches within OSV's per-request limit and retrying
// transient failures with exponential backoff. Note: results from the
// batch endpoint only contain vulnerability IDs — call EnrichResults
// afterward to populate Summary and FixedIn.
func (s *Scanner) ScanBatch(ctx context.Context, packages []PackageQuery) ([]ScanResult, error) {
	var results []ScanResult

	for start := 0; start < len(packages); start += osvBatchMaxSize {
		end := start + osvBatchMaxSize
		if end > len(packages) {
			end = len(packages)
		}
		chunk := packages[start:end]

		chunkResults, err := s.scanChunkWithRetry(ctx, chunk)
		if err != nil {
			return nil, fmt.Errorf("scanning batch [%d:%d]: %w", start, end, err)
		}
		results = append(results, chunkResults...)
	}

	return results, nil
}

func (s *Scanner) scanChunkWithRetry(ctx context.Context, chunk []PackageQuery) ([]ScanResult, error) {
	var lastErr error

	for attempt := 0; attempt < maxRetries; attempt++ {
		if attempt > 0 {
			backoff := baseBackoff * time.Duration(1<<uint(attempt-1))
			jitter := time.Duration(rand.Int63n(int64(backoff) / 2))
			select {
			case <-time.After(backoff + jitter):
			case <-ctx.Done():
				return nil, ctx.Err()
			}
		}

		results, err, retryable := s.scanChunk(ctx, chunk)
		if err == nil {
			return results, nil
		}
		lastErr = err
		if !retryable {
			return nil, err
		}
	}

	return nil, fmt.Errorf("exhausted %d retries, last error: %w", maxRetries, lastErr)
}

// scanChunk performs a single HTTP call. The bool return indicates
// whether the error is retryable (network/5xx/429) vs terminal (4xx
// other than 429, malformed response, count mismatch).
func (s *Scanner) scanChunk(ctx context.Context, chunk []PackageQuery) ([]ScanResult, error, bool) {
	reqBody := osvBatchRequest{}
	for _, pq := range chunk {
		eco := pq.Ecosystem
		if eco == "" {
			eco = "npm"
		}
		reqBody.Queries = append(reqBody.Queries, osvQuery{
			Package: osvPackage{Name: pq.Name, Ecosystem: eco},
			Version: pq.Version,
		})
	}

	body, err := json.Marshal(reqBody)
	if err != nil {
		return nil, fmt.Errorf("marshaling request: %w", err), false
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, s.baseURL, bytes.NewReader(body))
	if err != nil {
		return nil, fmt.Errorf("building request: %w", err), false
	}
	req.Header.Set("Content-Type", "application/json")

	resp, err := s.client.Do(req)
	if err != nil {
		// Network-level errors (timeout, connection reset) are retryable.
		return nil, fmt.Errorf("request failed: %w", err), true
	}
	defer resp.Body.Close()

	respBody, err := io.ReadAll(io.LimitReader(resp.Body, 20*1024*1024)) // 20MB cap on response
	if err != nil {
		return nil, fmt.Errorf("reading response: %w", err), true
	}

	switch {
	case resp.StatusCode == http.StatusTooManyRequests:
		return nil, fmt.Errorf("rate limited (429)"), true
	case resp.StatusCode >= 500:
		return nil, fmt.Errorf("server error (%d)", resp.StatusCode), true
	case resp.StatusCode >= 400:
		return nil, fmt.Errorf("client error (%d): %s", resp.StatusCode, respBody), false
	}

	var batchResp osvBatchResponse
	if err := json.Unmarshal(respBody, &batchResp); err != nil {
		return nil, fmt.Errorf("decoding response: %w", err), false
	}
	if len(batchResp.Results) != len(chunk) {
		return nil, fmt.Errorf("response count mismatch: got %d results for %d queries", len(batchResp.Results), len(chunk)), false
	}

	results := make([]ScanResult, len(chunk))
	for i, pq := range chunk {
		var vulns []Vulnerability
		for _, v := range batchResp.Results[i].Vulns {
			vulns = append(vulns, Vulnerability{
				ID:      v.ID,
				Summary: v.Summary,
				Aliases: v.Aliases,
				FixedIn: extractFixedVersion(v.Affected),
			})
		}
		results[i] = ScanResult{Package: pq, Vulnerabilities: vulns}
	}

	return results, nil, false
}

// FetchDetails retrieves full details for a single vulnerability ID from
// OSV's per-vulnerability endpoint. The batch endpoint only returns IDs,
// so this fills in Summary and FixedIn.
func (s *Scanner) FetchDetails(ctx context.Context, vulnID string) (Vulnerability, error) {
	url := fmt.Sprintf("%s/%s", s.detailBaseURL, vulnID)

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return Vulnerability{}, fmt.Errorf("building request: %w", err)
	}

	resp, err := s.client.Do(req)
	if err != nil {
		return Vulnerability{}, fmt.Errorf("request failed: %w", err)
	}
	defer resp.Body.Close()

	body, err := io.ReadAll(io.LimitReader(resp.Body, 5*1024*1024))
	if err != nil {
		return Vulnerability{}, fmt.Errorf("reading response: %w", err)
	}
	if resp.StatusCode != http.StatusOK {
		return Vulnerability{}, fmt.Errorf("fetching %s: status %d", vulnID, resp.StatusCode)
	}

	var v osvVuln
	if err := json.Unmarshal(body, &v); err != nil {
		return Vulnerability{}, fmt.Errorf("decoding vuln detail: %w", err)
	}

	return Vulnerability{
		ID:      v.ID,
		Summary: v.Summary,
		Aliases: v.Aliases,
		FixedIn: extractFixedVersion(v.Affected),
	}, nil
}

// EnrichResults fetches full details for every unique vulnerability ID
// found across results and merges them back in, so callers don't pay
// for duplicate detail fetches when the same vuln affects many packages.
// A failed detail fetch for one vuln does not abort the whole operation —
// the original (ID-only) vulnerability is left in place instead.
func (s *Scanner) EnrichResults(ctx context.Context, results []ScanResult) error {
	details := make(map[string]Vulnerability)

	for _, r := range results {
		for _, v := range r.Vulnerabilities {
			if _, ok := details[v.ID]; ok {
				continue
			}
			d, err := s.FetchDetails(ctx, v.ID)
			if err != nil {
				continue
			}
			details[v.ID] = d
		}
	}

	for i := range results {
		for j, v := range results[i].Vulnerabilities {
			if d, ok := details[v.ID]; ok {
				results[i].Vulnerabilities[j] = d
			}
		}
	}

	return nil
}

// extractFixedVersion pulls the first "fixed" version it finds across
// affected ranges. OSV can list multiple ranges/events; this returns
// a best-effort single value rather than modeling the full range structure.
func extractFixedVersion(affected []osvAffected) string {
	for _, a := range affected {
		for _, r := range a.Ranges {
			for _, e := range r.Events {
				if e.Fixed != "" {
					return e.Fixed
				}
			}
		}
	}
	return ""
}
