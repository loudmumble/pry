package scanner

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestGetProfiles(t *testing.T) {
	profiles := GetProfiles()
	if len(profiles) != 5 {
		t.Fatalf("GetProfiles() returned %d profiles, want 5", len(profiles))
	}

	names := make(map[string]bool)
	for _, p := range profiles {
		names[p.Name] = true
	}
	for _, want := range []string{"quick", "normal", "deep", "api", "passive"} {
		if !names[want] {
			t.Errorf("missing profile: %s", want)
		}
	}
}

func TestGetProfilesReturnsDefensiveCopy(t *testing.T) {
	p1 := GetProfiles()
	p1[0].Name = "mutated"
	p2 := GetProfiles()
	if p2[0].Name == "mutated" {
		t.Error("GetProfiles returned reference to internal slice, not a copy")
	}
}

func TestGetProfile(t *testing.T) {
	tests := []struct {
		name    string
		wantNil bool
	}{
		{"quick", false},
		{"normal", false},
		{"deep", false},
		{"api", false},
		{"QUICK", false},
		{"Quick", false},
		{"nonexistent", true},
		{"", true},
	}
	for _, tc := range tests {
		p := GetProfile(tc.name)
		if tc.wantNil && p != nil {
			t.Errorf("GetProfile(%q) = non-nil, want nil", tc.name)
		}
		if !tc.wantNil && p == nil {
			t.Errorf("GetProfile(%q) = nil, want profile", tc.name)
		}
	}
}

func TestProfileQuickCheckCount(t *testing.T) {
	p := GetProfile("quick")
	if len(p.Checks) != 16 {
		t.Errorf("quick profile has %d checks, want 16", len(p.Checks))
	}
}

func TestProfileNormalCheckCount(t *testing.T) {
	p := GetProfile("normal")
	if len(p.Checks) != 49 {
		t.Errorf("normal profile has %d checks, want 49", len(p.Checks))
	}
}

func TestProfileDeepCheckCount(t *testing.T) {
	p := GetProfile("deep")
	if p.Checks != nil {
		t.Errorf("deep profile Checks should be nil (all checks), got %d", len(p.Checks))
	}
}

func TestProfileAPICheckCount(t *testing.T) {
	p := GetProfile("api")
	if len(p.Checks) != 35 {
		t.Errorf("api profile has %d checks, want 35", len(p.Checks))
	}
}

func TestProfileConcurrencyValues(t *testing.T) {
	tests := []struct {
		name string
		want int
	}{
		{"quick", 10},
		{"normal", 5},
		{"deep", 3},
		{"api", 5},
	}
	for _, tc := range tests {
		p := GetProfile(tc.name)
		if p.Concurrency != tc.want {
			t.Errorf("profile %q concurrency = %d, want %d", tc.name, p.Concurrency, tc.want)
		}
	}
}

func TestProfileTimeoutValues(t *testing.T) {
	tests := []struct {
		name string
		want time.Duration
	}{
		{"quick", 5 * time.Second},
		{"normal", 10 * time.Second},
		{"deep", 15 * time.Second},
		{"api", 10 * time.Second},
	}
	for _, tc := range tests {
		p := GetProfile(tc.name)
		if p.Timeout != tc.want {
			t.Errorf("profile %q timeout = %v, want %v", tc.name, p.Timeout, tc.want)
		}
	}
}

func TestProfileCheckNamesExistInScanner(t *testing.T) {
	s := New(1, 5*time.Second)
	registered := make(map[string]bool)
	for _, name := range s.CheckNames() {
		registered[strings.ToLower(name)] = true
	}

	for _, profile := range GetProfiles() {
		if profile.Checks == nil {
			continue
		}
		for _, check := range profile.Checks {
			if !registered[strings.ToLower(check)] {
				t.Errorf("profile %q references unknown check: %s", profile.Name, check)
			}
		}
	}
}

func TestProfileNormalContainsAllQuick(t *testing.T) {
	quick := GetProfile("quick")
	normal := GetProfile("normal")
	normalSet := make(map[string]bool)
	for _, c := range normal.Checks {
		normalSet[c] = true
	}
	for _, c := range quick.Checks {
		if !normalSet[c] {
			t.Errorf("normal profile missing quick check: %s", c)
		}
	}
}

func TestScanWithProfileUnknown(t *testing.T) {
	s := New(1, 5*time.Second)
	_, err := s.ScanWithProfile("https://example.com", "nonexistent")
	if err == nil {
		t.Fatal("ScanWithProfile with unknown profile should return error")
	}
	if !strings.Contains(err.Error(), "nonexistent") {
		t.Errorf("error should mention profile name, got: %v", err)
	}
}

func TestScanWithProfileRunsOnlyProfileChecks(t *testing.T) {
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query().Get("q")
		if q != "" && strings.Contains(q, "<script>") {
			fmt.Fprint(w, q)
			return
		}
		fmt.Fprint(w, "ok")
	}))
	defer ts.Close()

	s := New(5, 5*time.Second)
	findings, err := s.ScanWithProfile(ts.URL, "quick")
	if err != nil {
		t.Fatalf("ScanWithProfile error: %v", err)
	}

	quickProfile := GetProfile("quick")
	quickChecks := make(map[string]bool)
	for _, c := range quickProfile.Checks {
		quickChecks[c] = true
	}

	for _, f := range findings {
		if !quickChecks[f.CheckName] {
			t.Errorf("finding from non-quick check %q leaked through", f.CheckName)
		}
	}
}

func TestScanWithProfileDeepRunsAll(t *testing.T) {
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, "ok")
	}))
	defer ts.Close()

	s := New(3, 5*time.Second)
	_, err := s.ScanWithProfile(ts.URL, "deep")
	if err != nil {
		t.Fatalf("ScanWithProfile deep error: %v", err)
	}
}

func TestScanBackwardCompatibility(t *testing.T) {
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, "ok")
	}))
	defer ts.Close()

	s := New(5, 5*time.Second)
	findings := s.Scan(ts.URL)
	_ = findings
}

func TestScanWithFilterThenScan(t *testing.T) {
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, "ok")
	}))
	defer ts.Close()

	s := New(1, 5*time.Second)
	s.FilterChecks([]string{"xss-reflected"})
	findings := s.Scan(ts.URL)
	for _, f := range findings {
		if f.CheckName != "xss-reflected" {
			t.Errorf("filtered scan returned check %q, want only xss-reflected", f.CheckName)
		}
	}
}
