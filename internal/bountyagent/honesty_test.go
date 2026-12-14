package bountyagent

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/loudmumble/pry/internal/ai"
	"github.com/loudmumble/pry/internal/scanner"
	"github.com/loudmumble/pry/internal/validator"
)

func TestExtractBaseDomain(t *testing.T) {
	cases := map[string]string{
		"https://app.example.com/login": "example.com",
		"example.com:8443/x":            "example.com",
		"http://127.0.0.1:8080/":        "",
		"http://[::1]:8080/":            "",
		"http://localhost:3000":         "",
		"https://example.com.":          "example.com",
	}
	for in, want := range cases {
		if got := ExtractBaseDomain(in); got != want {
			t.Errorf("ExtractBaseDomain(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestReportKeyIgnoresPayload(t *testing.T) {
	a := scanner.Finding{CheckName: "xss-reflected", URL: "http://t/search?q=<a>", Parameter: "q"}
	b := scanner.Finding{CheckName: "xss-reflected", URL: "http://t/search?q=<b>", Parameter: "q"}
	c := scanner.Finding{CheckName: "xss-reflected", URL: "http://t/search?id=<b>", Parameter: "id"}
	if reportKey(a) != reportKey(b) {
		t.Error("same flaw with different payloads gives different reports")
	}
	if reportKey(a) == reportKey(c) {
		t.Error("different parameters collapsed into one report")
	}
}

// With validation required, a finding no validator confirms is not reported,
// and the hunt log says why.
func TestHuntLoop_UnconfirmedFindingsAreExplained(t *testing.T) {
	ht := newHuntTarget(t)
	cfg := loopConfig()
	cfg.ValidationRequired = true
	t.Setenv("HOME", t.TempDir())
	empty := &validator.Registry{} // no validator handles anything
	agent := New(nil, scanner.New(4, 5*time.Second), empty, nil, nil, nil, ai.ToolDeps{}, cfg)

	result, err := agent.Hunt(context.Background(), loopTarget(ht), nil)
	if err != nil {
		t.Fatalf("hunt: %v", err)
	}
	log := stepMessages(result)
	if !strings.Contains(log, "NOT CONFIRMED (no validator handles these checks): ") || !strings.Contains(log, "xss-reflected ×1") {
		t.Errorf("unconfirmed finding not explained:\n%s", log)
	}
	if len(result.Reports) != 0 {
		t.Errorf("%d reports written for unconfirmed findings", len(result.Reports))
	}
}

func TestHuntLoop_OneReportPerFlaw(t *testing.T) {
	ht := newHuntTarget(t)
	agent := newLoopAgent(t, loopConfig())
	result, err := agent.Hunt(context.Background(), loopTarget(ht), nil)
	if err != nil {
		t.Fatalf("hunt: %v", err)
	}
	seen := map[string]bool{}
	for _, cf := range result.CritiquedFindings {
		seen[reportKey(cf.Finding)] = true
	}
	if len(result.Reports) != len(seen) {
		t.Errorf("%d reports for %d distinct flaws", len(result.Reports), len(seen))
	}
}

func TestCritiqueSaysWhenNoModelReviewed(t *testing.T) {
	ht := newHuntTarget(t)
	agent := newLoopAgent(t, loopConfig())
	f := scanner.Finding{CheckName: "xss-reflected", URL: ht.URL + "/search?q=%3Cb%3Epry%3C/b%3E", Payload: "<b>pry</b>", Parameter: "q"}
	got := agent.critiqueFinding(context.Background(), f)
	if got.AIReviewed || got.AISkipped == "" {
		t.Errorf("critique without a model claims a review: %+v", got)
	}
	if !got.Reproduced {
		t.Errorf("HTTP reproduction failed: %+v", got)
	}
}
