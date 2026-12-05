package scanner

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"io"
	"math"
	"net/http"
	"net/url"
	"regexp"
	"sort"
	"strings"
	"sync"
)

var (
	reNormUUID   = regexp.MustCompile(`(?i)^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)
	reNormInt    = regexp.MustCompile(`^\d+$`)
	reNormHex    = regexp.MustCompile(`(?i)^[0-9a-f]{16,}$`)
	reNormTokens = regexp.MustCompile(`[A-Za-z0-9_]{3,}`)
)

// NormalizeRouteKey produces a structural route key for scan deduplication so
// parameterized REST URLs (e.g. /users/123?sort=asc and /users/456?sort=desc)
// collapse to the same key ("GET https://host/users/{int}?sort").
func NormalizeRouteKey(method, rawURL string) string {
	m := strings.ToUpper(strings.TrimSpace(method))
	if m == "" {
		m = "GET"
	}
	u, err := url.Parse(strings.TrimSpace(rawURL))
	if err != nil || u.Host == "" {
		return m + " " + strings.TrimSpace(rawURL)
	}

	segs := strings.Split(u.Path, "/")
	for i, seg := range segs {
		if seg == "" {
			continue
		}
		switch {
		case reNormInt.MatchString(seg):
			segs[i] = "{int}"
		case reNormUUID.MatchString(seg):
			segs[i] = "{uuid}"
		case reNormHex.MatchString(seg):
			segs[i] = "{hex}"
		}
	}
	normPath := strings.Join(segs, "/")
	if normPath == "" {
		normPath = "/"
	}

	var paramNames []string
	if u.RawQuery != "" {
		q := u.Query()
		for k := range q {
			paramNames = append(paramNames, k)
		}
		sort.Strings(paramNames)
	}

	key := m + " " + strings.ToLower(u.Scheme) + "://" + strings.ToLower(u.Host) + normPath
	if len(paramNames) > 0 {
		key += "?" + strings.Join(paramNames, "&")
	}
	return key
}

// RouteDeduplicator tracks normalized route keys seen during a crawl/scan
// session so structurally identical parameterized routes are not rescanned.
type RouteDeduplicator struct {
	mu   sync.Mutex
	seen map[string]bool
}

// NewRouteDeduplicator constructs an empty concurrency-safe deduplicator.
func NewRouteDeduplicator() *RouteDeduplicator {
	return &RouteDeduplicator{seen: make(map[string]bool)}
}

// SeenOrAdd returns true if an equivalent route was already recorded; otherwise
// records it and returns false.
func (d *RouteDeduplicator) SeenOrAdd(method, rawURL string) bool {
	key := NormalizeRouteKey(method, rawURL)
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.seen[key] {
		return true
	}
	d.seen[key] = true
	return false
}

// Count returns the number of unique normalized routes tracked.
func (d *RouteDeduplicator) Count() int {
	d.mu.Lock()
	defer d.mu.Unlock()
	return len(d.seen)
}

// Reset clears all tracked routes.
func (d *RouteDeduplicator) Reset() {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.seen = make(map[string]bool)
}

// HostBaseline fingerprints a host's response to guaranteed-nonexistent paths
// so active discovery/disclosure checks can filter out SPA catch-all 200 OK
// shells and custom soft-404 pages.
type HostBaseline struct {
	Origin        string
	StatusCode    int
	AvgBodyLength int
	TokenSet      map[string]struct{}
	Valid         bool
}

func randomProbeToken() string {
	var b [6]byte
	_, _ = rand.Read(b[:])
	return hex.EncodeToString(b[:])
}

func extractTokenSet(body string) map[string]struct{} {
	if len(body) > 32768 {
		body = body[:32768]
	}
	matches := reNormTokens.FindAllString(strings.ToLower(body), 500)
	set := make(map[string]struct{}, len(matches))
	for _, tok := range matches {
		set[tok] = struct{}{}
	}
	return set
}

func tokenJaccard(a, b map[string]struct{}) float64 {
	if len(a) == 0 && len(b) == 0 {
		return 1.0
	}
	if len(a) == 0 || len(b) == 0 {
		return 0.0
	}
	inter := 0
	for k := range a {
		if _, ok := b[k]; ok {
			inter++
		}
	}
	union := len(a) + len(b) - inter
	if union == 0 {
		return 0
	}
	return float64(inter) / float64(union)
}

// ComputeSoft404Baseline probes two guaranteed-nonexistent paths on origin and
// builds a baseline signature for detecting soft-404 / SPA catch-all responses.
func ComputeSoft404Baseline(ctx context.Context, client *http.Client, origin string) HostBaseline {
	origin = strings.TrimRight(origin, "/")
	if origin == "" || client == nil {
		return HostBaseline{}
	}
	probes := []string{
		origin + "/__pry_nonexistent_" + randomProbeToken(),
		origin + "/__pry_nonexistent_" + randomProbeToken() + ".json",
	}
	var statuses []int
	var lengths []int
	var sets []map[string]struct{}

	for _, p := range probes {
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, p, nil)
		if err != nil {
			continue
		}
		resp, err := client.Do(req)
		if err != nil {
			continue
		}
		raw, _ := io.ReadAll(io.LimitReader(resp.Body, 64<<10))
		_ = resp.Body.Close()
		statuses = append(statuses, resp.StatusCode)
		lengths = append(lengths, len(raw))
		sets = append(sets, extractTokenSet(string(raw)))
	}
	if len(statuses) == 0 {
		return HostBaseline{}
	}
	// If the server already returns real 404/410, soft-404 suppression is not needed for 200s,
	// but we still record the baseline status & token signature.
	avgLen := lengths[0]
	if len(lengths) == 2 {
		avgLen = (lengths[0] + lengths[1]) / 2
	}
	merged := sets[0]
	if len(sets) == 2 {
		// Keep intersection of tokens across both probes so random URL reflection doesn't pollute signature.
		inter := make(map[string]struct{})
		for k := range sets[0] {
			if _, ok := sets[1][k]; ok {
				inter[k] = struct{}{}
			}
		}
		if len(inter) > 0 {
			merged = inter
		}
	}
	return HostBaseline{
		Origin:        origin,
		StatusCode:    statuses[0],
		AvgBodyLength: avgLen,
		TokenSet:      merged,
		Valid:         true,
	}
}

// IsSoft404 returns true when (status, body) matches the host's nonexistent-path
// catch-all baseline (e.g., an SPA returning 200 OK index.html for unknown routes).
func (b HostBaseline) IsSoft404(status int, body string) bool {
	if !b.Valid {
		return false
	}
	if status == http.StatusNotFound || status == http.StatusGone {
		return true
	}
	if status != b.StatusCode {
		return false
	}
	// Length similarity within 15% (or +/- 128 bytes for small shells) AND high token Jaccard.
	diff := math.Abs(float64(len(body) - b.AvgBodyLength))
	maxLen := math.Max(float64(b.AvgBodyLength), 1)
	lenClose := diff <= 128 || (diff/maxLen) <= 0.15
	if !lenClose {
		return false
	}
	sim := tokenJaccard(b.TokenSet, extractTokenSet(body))
	return sim >= 0.80
}
