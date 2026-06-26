package automation

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestParsePlanValidation(t *testing.T) {
	if _, err := ParsePlan([]byte("name: x\njobs: []\n")); err == nil {
		t.Error("expected error for empty jobs")
	}
	if _, err := ParsePlan([]byte("name: x\njobs:\n  - type: bogus\n")); err == nil {
		t.Error("expected error for unknown job type")
	}
	p, err := ParsePlan([]byte("name: ok\njobs:\n  - type: scan\n    name: s\n"))
	if err != nil || len(p.Jobs) != 1 || p.Jobs[0].Type != "scan" {
		t.Fatalf("valid plan failed: %v %+v", err, p)
	}
}

func TestPlanRunEndToEnd(t *testing.T) {
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		w.Write([]byte(`<html><body><a href="/page2">p2</a></body></html>`))
	}))
	defer ts.Close()

	reportPath := filepath.Join(t.TempDir(), "findings.json")
	planYAML := `
name: smoke
vars:
  target: ` + ts.URL + `
jobs:
  - type: crawl
    name: discover
    with:
      max_pages: 3
      timeout_sec: 5
  - type: scan
    name: audit
    with:
      timeout_sec: 5
  - type: report
    name: out
    with:
      format: json
      path: ` + reportPath + `
`
	plan, err := ParsePlan([]byte(planYAML))
	if err != nil {
		t.Fatalf("ParsePlan: %v", err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	res, err := plan.Run(ctx)
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if len(res.Jobs) != 3 {
		t.Fatalf("expected 3 job results, got %d", len(res.Jobs))
	}
	for _, jr := range res.Jobs {
		if !jr.OK {
			t.Errorf("job %q failed: %s", jr.Name, jr.Error)
		}
	}
	// Crawl discovered at least the seed.
	foundSeed := false
	for _, u := range res.URLs {
		if strings.HasPrefix(u, ts.URL) {
			foundSeed = true
		}
	}
	if !foundSeed {
		t.Errorf("crawl discovered no URLs: %v", res.URLs)
	}
	// Report file written and is valid JSON.
	data, err := os.ReadFile(reportPath)
	if err != nil {
		t.Fatalf("report not written: %v", err)
	}
	var parsed []interface{}
	if err := json.Unmarshal(data, &parsed); err != nil {
		t.Fatalf("report not valid JSON: %v", err)
	}
}
