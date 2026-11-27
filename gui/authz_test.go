package main

import "testing"

func TestAuthzVerdict(t *testing.T) {
	cases := []struct {
		name                   string
		oS, oL, aS, aL, nS, nL int
		anon                   bool
		want                   string
	}{
		{"second user refused", 200, 1000, 403, 20, 401, 20, true, "enforced"},
		{"second user redirected to login", 200, 1000, 302, 0, 302, 0, true, "enforced"},
		{"second user not found", 200, 1000, 404, 50, 404, 50, true, "enforced"},
		{"same data for second user, anonymous refused", 200, 1000, 200, 1004, 401, 20, true, "bypass"},
		{"same for everyone", 200, 1000, 200, 1000, 200, 998, true, "public"},
		{"second user sees own data", 200, 1000, 200, 400, 401, 20, true, "different"},
		{"owner session expired", 401, 20, 401, 20, 401, 20, true, "baseline_failed"},
		{"same data, anonymous not tested", 200, 1000, 200, 1000, 0, 0, false, "bypass"},
	}
	for _, c := range cases {
		got, _ := authzVerdict(c.oS, c.oL, c.aS, c.aL, c.nS, c.nL, c.anon)
		if got != c.want {
			t.Errorf("%s: verdict = %q, want %q", c.name, got, c.want)
		}
	}
}

func TestAuthzSimilar(t *testing.T) {
	if !authzSimilar(200, 10, 200, 30) {
		t.Error("small absolute differences (CSRF tokens, timestamps) should count as similar")
	}
	if authzSimilar(200, 1000, 200, 1200) {
		t.Error("a 20% length difference is not the same response")
	}
	if authzSimilar(200, 1000, 204, 1000) {
		t.Error("different statuses are never similar")
	}
}
