package scanner

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

// TestInsertionPointEval runs an end-to-end recall & false-positive evaluation
// of ScanRawRequest across JSON body fields, cookies, and custom headers.
func TestInsertionPointEval(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/profile":
			var body map[string]interface{}
			raw, _ := io.ReadAll(r.Body)
			_ = json.Unmarshal(raw, &body)
			user, _ := body["user"].(map[string]interface{})
			name, _ := user["name"].(string)
			bio, _ := user["bio"].(string)

			if strings.Contains(name, "'") {
				w.WriteHeader(http.StatusInternalServerError)
				_, _ = w.Write([]byte("You have an error in your SQL syntax near '" + name + "'"))
				return
			}
			if strings.Contains(bio, "{{191*193}}") {
				w.WriteHeader(http.StatusOK)
				_, _ = w.Write([]byte(`{"rendered":"36863"}`))
				return
			}
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"ok":true}`))

		case "/render":
			theme := ""
			if c, err := r.Cookie("theme"); err == nil {
				theme = c.Value
			}
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			_, _ = fmt.Fprintf(w, "<html><body>Theme: %s</body></html>", theme)

		case "/benign":
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"status":"healthy"}`))
		}
	}))
	defer srv.Close()

	sc := New(4, 5*time.Second)

	// 1. Seeded JSON POST with nested SQLi (user.name) + SSTI (user.bio)
	jsonRaw := "POST /api/profile HTTP/1.1\r\n" +
		"Host: " + srv.Listener.Addr().String() + "\r\n" +
		"Content-Type: application/json\r\n" +
		"Authorization: Bearer test-token\r\n\r\n" +
		`{"user":{"name":"alice","bio":"hello"}}`

	findings, err := sc.ScanRawRequest(context.Background(), jsonRaw, "http")
	if err != nil {
		t.Fatalf("ScanRawRequest failed: %v", err)
	}
	foundSQLi, foundSSTI := false, false
	for _, f := range findings {
		if f.RawRequest == "" || f.RawResponse == "" {
			t.Errorf("finding %s missing RawRequest or RawResponse", f.CheckName)
		}
		if f.CheckName == "insertion-sqli-error" && f.Parameter == "json:user.name" {
			foundSQLi = true
		}
		if f.CheckName == "insertion-ssti" && f.Parameter == "json:user.bio" {
			foundSSTI = true
		}
		// Verify 1-click re-verification succeeds on every finding!
		vr := sc.VerifyFinding(context.Background(), f)
		if !vr.Verified {
			t.Errorf("VerifyFinding failed on live finding %s (%s): %s", f.CheckName, f.Parameter, vr.Note)
		}
	}
	if !foundSQLi || !foundSSTI {
		t.Fatalf("expected both json:user.name SQLi and json:user.bio SSTI; got %+v", findings)
	}

	// 2. Seeded Cookie HTML reflection
	cookieRaw := "GET /render HTTP/1.1\r\n" +
		"Host: " + srv.Listener.Addr().String() + "\r\n" +
		"Cookie: theme=dark\r\n\r\n"
	cookieFindings, err := sc.ScanRawRequest(context.Background(), cookieRaw, "http")
	if err != nil {
		t.Fatalf("ScanRawRequest cookie failed: %v", err)
	}
	if len(cookieFindings) != 1 || cookieFindings[0].Parameter != "cookie:theme" {
		t.Fatalf("expected cookie:theme reflection finding, got %+v", cookieFindings)
	}

	// 3. Benign endpoint must yield 0 false positives
	benignRaw := "POST /benign HTTP/1.1\r\n" +
		"Host: " + srv.Listener.Addr().String() + "\r\n" +
		"Content-Type: application/json\r\n\r\n" +
		`{"q":"normal"}`
	benignFindings, err := sc.ScanRawRequest(context.Background(), benignRaw, "http")
	if err != nil {
		t.Fatalf("ScanRawRequest benign failed: %v", err)
	}
	if len(benignFindings) != 0 {
		t.Fatalf("expected 0 false positives on benign endpoint, got %+v", benignFindings)
	}
}
