package vuln

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
)

// scanWithTestURL points the scanner at a local httptest server instead
// of the real OSV endpoint, then runs a batch scan.
func scanWithTestURL(t *testing.T, s *Scanner, url string, packages []PackageQuery) ([]ScanResult, error) {
	t.Helper()
	s.baseURL = url
	return s.ScanBatch(context.Background(), packages)
}

func TestScanBatch_NoVulnerabilities(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req osvBatchRequest
		json.NewDecoder(r.Body).Decode(&req)

		resp := osvBatchResponse{
			Results: make([]struct {
				Vulns []osvVuln `json:"vulns"`
			}, len(req.Queries)),
		}
		json.NewEncoder(w).Encode(resp)
	}))
	defer server.Close()

	s := &Scanner{client: server.Client()}
	results, err := scanWithTestURL(t, s, server.URL, []PackageQuery{
		{Name: "express", Version: "4.18.2"},
	})
	if err != nil {
		t.Fatalf("expected no error, got: %v", err)
	}
	if len(results) != 1 {
		t.Fatalf("expected 1 result, got %d", len(results))
	}
	if len(results[0].Vulnerabilities) != 0 {
		t.Errorf("expected no vulnerabilities, got %d", len(results[0].Vulnerabilities))
	}
}

func TestScanBatch_WithVulnerabilities(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req osvBatchRequest
		json.NewDecoder(r.Body).Decode(&req)

		resp := osvBatchResponse{
			Results: make([]struct {
				Vulns []osvVuln `json:"vulns"`
			}, len(req.Queries)),
		}
		resp.Results[0].Vulns = []osvVuln{
			{
				ID:      "GHSA-test-1234",
				Summary: "Test vulnerability in example package",
				Aliases: []string{"CVE-2024-0001"},
				Affected: []osvAffected{
					{Ranges: []osvRange{{Events: []osvEvent{{Fixed: "1.2.3"}}}}},
				},
			},
		}
		json.NewEncoder(w).Encode(resp)
	}))
	defer server.Close()

	s := &Scanner{client: server.Client()}
	results, err := scanWithTestURL(t, s, server.URL, []PackageQuery{
		{Name: "vulnerable-pkg", Version: "1.0.0"},
	})
	if err != nil {
		t.Fatalf("expected no error, got: %v", err)
	}
	if len(results[0].Vulnerabilities) != 1 {
		t.Fatalf("expected 1 vulnerability, got %d", len(results[0].Vulnerabilities))
	}

	v := results[0].Vulnerabilities[0]
	if v.ID != "GHSA-test-1234" {
		t.Errorf("expected ID GHSA-test-1234, got %s", v.ID)
	}
	if v.FixedIn != "1.2.3" {
		t.Errorf("expected FixedIn 1.2.3, got %s", v.FixedIn)
	}
	if len(v.Aliases) != 1 || v.Aliases[0] != "CVE-2024-0001" {
		t.Errorf("expected alias CVE-2024-0001, got %v", v.Aliases)
	}
}

func TestScanBatch_RetriesOn429ThenSucceeds(t *testing.T) {
	var callCount int32

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		count := atomic.AddInt32(&callCount, 1)
		if count == 1 {
			w.WriteHeader(http.StatusTooManyRequests)
			return
		}

		var req osvBatchRequest
		json.NewDecoder(r.Body).Decode(&req)
		resp := osvBatchResponse{
			Results: make([]struct {
				Vulns []osvVuln `json:"vulns"`
			}, len(req.Queries)),
		}
		json.NewEncoder(w).Encode(resp)
	}))
	defer server.Close()

	s := &Scanner{client: server.Client()}
	results, err := scanWithTestURL(t, s, server.URL, []PackageQuery{
		{Name: "express", Version: "4.18.2"},
	})
	if err != nil {
		t.Fatalf("expected retry to succeed, got error: %v", err)
	}
	if len(results) != 1 {
		t.Fatalf("expected 1 result after retry, got %d", len(results))
	}
	if atomic.LoadInt32(&callCount) < 2 {
		t.Errorf("expected at least 2 calls (initial + retry), got %d", callCount)
	}
}

func TestScanBatch_TerminalErrorDoesNotRetry(t *testing.T) {
	var callCount int32

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt32(&callCount, 1)
		w.WriteHeader(http.StatusBadRequest) // 400 = terminal, not retryable
	}))
	defer server.Close()

	s := &Scanner{client: server.Client()}
	_, err := scanWithTestURL(t, s, server.URL, []PackageQuery{
		{Name: "express", Version: "4.18.2"},
	})
	if err == nil {
		t.Fatal("expected error for 400 response, got nil")
	}
	if atomic.LoadInt32(&callCount) != 1 {
		t.Errorf("expected exactly 1 call (no retry on terminal error), got %d", callCount)
	}
}

func TestScanBatch_ResultCountMismatchIsError(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// Deliberately return fewer results than queries sent.
		resp := osvBatchResponse{
			Results: make([]struct {
				Vulns []osvVuln `json:"vulns"`
			}, 0),
		}
		json.NewEncoder(w).Encode(resp)
	}))
	defer server.Close()

	s := &Scanner{client: server.Client()}
	_, err := scanWithTestURL(t, s, server.URL, []PackageQuery{
		{Name: "express", Version: "4.18.2"},
		{Name: "lodash", Version: "4.17.21"},
	})
	if err == nil {
		t.Fatal("expected error for result count mismatch, got nil")
	}
	if !strings.Contains(err.Error(), "count mismatch") {
		t.Errorf("unexpected error message: %v", err)
	}
}

func TestScanBatch_DefaultsEcosystemToNpm(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req osvBatchRequest
		json.NewDecoder(r.Body).Decode(&req)

		if len(req.Queries) != 1 || req.Queries[0].Package.Ecosystem != "npm" {
			t.Errorf("expected ecosystem to default to npm, got: %+v", req.Queries)
		}

		resp := osvBatchResponse{
			Results: make([]struct {
				Vulns []osvVuln `json:"vulns"`
			}, len(req.Queries)),
		}
		json.NewEncoder(w).Encode(resp)
	}))
	defer server.Close()

	s := &Scanner{client: server.Client()}
	_, err := scanWithTestURL(t, s, server.URL, []PackageQuery{
		{Name: "express", Version: "4.18.2"}, // Ecosystem left blank
	})
	if err != nil {
		t.Fatalf("expected no error, got: %v", err)
	}
}

func TestEnrichResults_DeduplicatesDetailFetches(t *testing.T) {
	var detailCallCount int32

	detailServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt32(&detailCallCount, 1)
		v := osvVuln{
			ID:      "GHSA-shared-1111",
			Summary: "Shared vuln affecting two packages",
			Affected: []osvAffected{
				{Ranges: []osvRange{{Events: []osvEvent{{Fixed: "2.0.0"}}}}},
			},
		}
		json.NewEncoder(w).Encode(v)
	}))
	defer detailServer.Close()

	s := &Scanner{client: detailServer.Client(), detailBaseURL: detailServer.URL}

	results := []ScanResult{
		{
			Package:         PackageQuery{Name: "pkg-a", Version: "1.0.0"},
			Vulnerabilities: []Vulnerability{{ID: "GHSA-shared-1111"}},
		},
		{
			Package:         PackageQuery{Name: "pkg-b", Version: "1.0.0"},
			Vulnerabilities: []Vulnerability{{ID: "GHSA-shared-1111"}},
		},
	}

	if err := s.EnrichResults(context.Background(), results); err != nil {
		t.Fatalf("expected no error, got: %v", err)
	}

	if atomic.LoadInt32(&detailCallCount) != 1 {
		t.Errorf("expected exactly 1 detail fetch (deduplicated), got %d", detailCallCount)
	}

	for _, r := range results {
		if r.Vulnerabilities[0].Summary != "Shared vuln affecting two packages" {
			t.Errorf("expected enriched summary on %s, got: %q", r.Package.Name, r.Vulnerabilities[0].Summary)
		}
		if r.Vulnerabilities[0].FixedIn != "2.0.0" {
			t.Errorf("expected FixedIn 2.0.0 on %s, got: %q", r.Package.Name, r.Vulnerabilities[0].FixedIn)
		}
	}
}

func TestFetchDetails_NotFound(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusNotFound)
	}))
	defer server.Close()

	s := &Scanner{client: server.Client(), detailBaseURL: server.URL}

	_, err := s.FetchDetails(context.Background(), "GHSA-doesnotexist")
	if err == nil {
		t.Fatal("expected error for 404 response, got nil")
	}
}

func TestEnrichResults_FailedFetchDoesNotBreakReport(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusInternalServerError)
	}))
	defer server.Close()

	s := &Scanner{client: server.Client(), detailBaseURL: server.URL}

	results := []ScanResult{
		{
			Package:         PackageQuery{Name: "pkg-a", Version: "1.0.0"},
			Vulnerabilities: []Vulnerability{{ID: "GHSA-fails-1111", Summary: ""}},
		},
	}

	if err := s.EnrichResults(context.Background(), results); err != nil {
		t.Fatalf("expected EnrichResults to tolerate detail-fetch failures, got: %v", err)
	}
	if results[0].Vulnerabilities[0].ID != "GHSA-fails-1111" {
		t.Error("expected original vulnerability to remain in results despite fetch failure")
	}
}
