package main

import (
	"fmt"
	"regexp"
	"strings"
	"sync"

	"github.com/loudmumble/pry/pkg/proxy"
	"github.com/wailsapp/wails/v2/pkg/runtime"
)

// AuthzRoleProfile defines one named role (e.g. "Admin", "Org-B User",
// "Read-Only", "Anonymous") for N-role authorization matrix testing.
type AuthzRoleProfile struct {
	Name      string        `json:"name"`
	Headers   []AuthzHeader `json:"headers"`
	Anonymous bool          `json:"anonymous"`
}

// AuthzMatrixRequest replays selected history entries across N named roles.
type AuthzMatrixRequest struct {
	RunID        string             `json:"run_id,omitempty"`
	EntryIDs     []string           `json:"entry_ids"`
	Roles        []AuthzRoleProfile `json:"roles"`
	StripHeaders []string           `json:"strip_headers"`
	TimeoutMs    int                `json:"timeout_ms"`
	Concurrency  int                `json:"concurrency"`
}

// AuthzMatrixCell is one role's replay outcome for a single endpoint.
type AuthzMatrixCell struct {
	Role       string  `json:"role"`
	Status     int     `json:"status"`
	Length     int     `json:"length"`
	Similarity float64 `json:"similarity"`
	Verdict    string  `json:"verdict"` // bypass | enforced | public | different | error
	Detail     string  `json:"detail"`
}

// AuthzMatrixRow holds the baseline and all N role outcomes for one endpoint.
type AuthzMatrixRow struct {
	RunID      string            `json:"run_id,omitempty"`
	EntryID    string            `json:"entry_id"`
	Method     string            `json:"method"`
	URL        string            `json:"url"`
	OrigStatus int               `json:"orig_status"`
	OrigLength int               `json:"orig_length"`
	Cells      []AuthzMatrixCell `json:"cells"`
}

var (
	authzTimestampRe = regexp.MustCompile(`\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2})?`)
	authzUUIDRe      = regexp.MustCompile(`(?i)[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}`)
	authzCSRFRe      = regexp.MustCompile(`(?i)(?:csrf[_-]?token|nonce|request[_-]?id)["']?\s*[:=]\s*["']?[A-Za-z0-9._-]{8,}["']?`)
)

// normalizeForAuthzDiff strips common dynamic tokens (timestamps, UUIDs,
// CSRF/nonce fields) so structural response comparison is resilient to noise.
func normalizeForAuthzDiff(body string) string {
	s := authzTimestampRe.ReplaceAllString(body, "<TS>")
	s = authzUUIDRe.ReplaceAllString(s, "<UUID>")
	s = authzCSRFRe.ReplaceAllString(s, "<NONCE>")
	return strings.TrimSpace(s)
}

// normalizedSimilarity computes a fast, deterministic 0..1 similarity score
// between two normalized response bodies using length + token Jaccard overlap.
func normalizedSimilarity(a, b string) float64 {
	na := normalizeForAuthzDiff(a)
	nb := normalizeForAuthzDiff(b)
	if na == nb {
		return 1.0
	}
	if na == "" || nb == "" {
		return 0.0
	}
	tokA := strings.Fields(na)
	tokB := strings.Fields(nb)
	if len(tokA) == 0 || len(tokB) == 0 {
		return 0.0
	}
	setA := make(map[string]struct{}, len(tokA))
	for _, t := range tokA {
		setA[t] = struct{}{}
	}
	inter := 0
	setB := make(map[string]struct{}, len(tokB))
	for _, t := range tokB {
		if _, dup := setB[t]; dup {
			continue
		}
		setB[t] = struct{}{}
		if _, ok := setA[t]; ok {
			inter++
		}
	}
	union := len(setA) + len(setB) - inter
	if union == 0 {
		return 1.0
	}
	return float64(inter) / float64(union)
}

func (a *App) authzReplayBody(entry *proxy.RequestEntry, headers map[string]string, timeoutMs int, verifyTLS bool) (int, string, error) {
	timeoutSec := (timeoutMs + 999) / 1000
	if timeoutSec <= 0 {
		timeoutSec = 10
	}
	resp, err := proxy.Repeat(proxy.RepeatRequest{
		Method:    entry.Method,
		URL:       entry.URL,
		Headers:   headers,
		Body:      string(entry.RequestBody),
		Timeout:   timeoutSec,
		VerifyTLS: verifyTLS,
	})
	if err != nil {
		return 0, "", err
	}
	return resp.Status, resp.Body, nil
}

// RunAuthzMatrix replays up to 500 history entries across N named roles with
// bounded concurrency and noise-normalized structural diffing.
func (a *App) RunAuthzMatrix(req AuthzMatrixRequest) ([]AuthzMatrixRow, error) {
	if len(req.EntryIDs) == 0 {
		return nil, fmt.Errorf("select at least one request to test")
	}
	if len(req.Roles) == 0 {
		return nil, fmt.Errorf("configure at least one role profile")
	}
	if len(req.EntryIDs) > 500 {
		req.EntryIDs = req.EntryIDs[:500]
	}
	conc := req.Concurrency
	if conc <= 0 {
		conc = 4
	}
	if conc > 8 {
		conc = 8
	}

	a.mu.RLock()
	verifyTLS := a.settings.SSLVerify
	a.mu.RUnlock()

	sessionHeaders := map[string]bool{
		"authorization": true, "cookie": true, "x-api-key": true, "x-auth-token": true,
	}
	for _, h := range req.StripHeaders {
		if name := strings.ToLower(strings.TrimSpace(h)); name != "" {
			sessionHeaders[name] = true
		}
	}
	for _, role := range req.Roles {
		for _, h := range role.Headers {
			if name := strings.ToLower(strings.TrimSpace(h.Name)); name != "" {
				sessionHeaders[name] = true
			}
		}
	}

	rows := make([]AuthzMatrixRow, len(req.EntryIDs))
	valid := make([]bool, len(req.EntryIDs))

	sem := make(chan struct{}, conc)
	var wg sync.WaitGroup

	for idx, id := range req.EntryIDs {
		entry := a.GetEntry(id)
		if entry == nil {
			continue
		}
		valid[idx] = true
		wg.Add(1)
		go func(i int, e *proxy.RequestEntry) {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()

			origHdrs := make(map[string]string, len(e.RequestHeaders))
			baseHdrs := make(map[string]string, len(e.RequestHeaders))
			for name, values := range e.RequestHeaders {
				lower := strings.ToLower(name)
				if lower == "content-length" || lower == "accept-encoding" || lower == "connection" {
					continue
				}
				val := strings.Join(values, ", ")
				if lower == "cookie" {
					val = strings.Join(values, "; ")
				}
				origHdrs[name] = val
				if !sessionHeaders[lower] {
					baseHdrs[name] = val
				}
			}

			row := AuthzMatrixRow{
				EntryID: e.ID,
				Method:  e.Method,
				URL:     e.URL,
				Cells:   make([]AuthzMatrixCell, len(req.Roles)),
			}

			origStatus, origBody, origErr := a.authzReplayBody(e, origHdrs, req.TimeoutMs, verifyTLS)
			row.OrigStatus = origStatus
			row.OrigLength = len(origBody)

			for rIdx, role := range req.Roles {
				cell := AuthzMatrixCell{Role: role.Name}
				if origErr != nil {
					cell.Verdict, cell.Detail = "error", origErr.Error()
					row.Cells[rIdx] = cell
					continue
				}
				roleHdrs := make(map[string]string, len(baseHdrs)+len(role.Headers))
				for k, v := range baseHdrs {
					roleHdrs[k] = v
				}
				if !role.Anonymous {
					for _, h := range role.Headers {
						if name := strings.TrimSpace(h.Name); name != "" {
							roleHdrs[name] = h.Value
						}
					}
				}
				st, body, err := a.authzReplayBody(e, roleHdrs, req.TimeoutMs, verifyTLS)
				if err != nil {
					cell.Verdict, cell.Detail = "error", err.Error()
				} else {
					cell.Status = st
					cell.Length = len(body)
					cell.Similarity = normalizedSimilarity(origBody, body)
					switch {
					case st == 401 || st == 403 || st == 404:
						cell.Verdict = "enforced"
						cell.Detail = fmt.Sprintf("refused with %d", st)
					case origStatus >= 200 && origStatus < 300 && st >= 200 && st < 300 && cell.Similarity >= 0.85:
						if role.Anonymous {
							cell.Verdict = "public"
							cell.Detail = fmt.Sprintf("unauthenticated %d (%.0f%% similar)", st, cell.Similarity*100)
						} else {
							cell.Verdict = "bypass"
							cell.Detail = fmt.Sprintf("role %q got %d (%.0f%% similar)", role.Name, st, cell.Similarity*100)
						}
					default:
						cell.Verdict = "different"
						cell.Detail = fmt.Sprintf("%d (%.0f%% similar)", st, cell.Similarity*100)
					}
				}
				row.Cells[rIdx] = cell
			}

			row.RunID = req.RunID
			rows[i] = row
			if a.ctx != nil {
				runtime.EventsEmit(a.ctx, "authz:matrix-row", row)
			}
		}(idx, entry)
	}
	wg.Wait()

	out := make([]AuthzMatrixRow, 0, len(rows))
	for i, ok := range valid {
		if ok {
			out = append(out, rows[i])
		}
	}
	return out, nil
}
