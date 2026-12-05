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

func TestInsertionPointReviewFixes(t *testing.T) {
	// 1. Literal dot JSON key + JSON array traversal + 64-bit integer preservation.
	rawJSON := "POST /api/v1/a%2Fb HTTP/1.1\r\n" +
		"Host: example.test\r\n" +
		"Content-Type: application/json\r\n\r\n" +
		`{"user.name":"alice","big_id":9007199254740993,"items":[{"q":"hello"}]}`

	parsed, err := ParseRawRequest(rawJSON, "https")
	if err != nil {
		t.Fatalf("ParseRawRequest failed: %v", err)
	}
	if parsed.EscapedPath != "/api/v1/a%2Fb" {
		t.Fatalf("expected EscapedPath '/api/v1/a%%2Fb', got %q", parsed.EscapedPath)
	}
	pts := ExtractInsertionPoints(parsed)
	var dotIP, arrIP *InsertionPoint
	for i := range pts {
		if pts[i].Kind == "json" && pts[i].Name == "user.name" {
			dotIP = &pts[i]
		}
		if pts[i].Kind == "json" && pts[i].Name == "items[0].q" {
			arrIP = &pts[i]
		}
	}
	if dotIP == nil {
		t.Fatalf("missing literal-dot JSON insertion point in %+v", pts)
	}
	if arrIP == nil {
		t.Fatalf("missing JSON array element insertion point in %+v", pts)
	}

	reqDot, wireDot, err := MutateInsertionPoint(context.Background(), parsed, *dotIP, "bob")
	if err != nil {
		t.Fatalf("MutateInsertionPoint dot key failed: %v", err)
	}
	if !strings.Contains(wireDot, "POST /api/v1/a%2Fb HTTP/1.1") {
		t.Fatalf("escaped path lost in wire request: %s", wireDot)
	}
	bodyBytes, _ := io.ReadAll(reqDot.Body)
	if !strings.Contains(string(bodyBytes), `"user.name":"bob"`) {
		t.Fatalf("literal dot key was not mutated cleanly: %s", string(bodyBytes))
	}
	if !strings.Contains(string(bodyBytes), `9007199254740993`) {
		t.Fatalf("64-bit integer lost precision during mutation: %s", string(bodyBytes))
	}

	reqArr, _, err := MutateInsertionPoint(context.Background(), parsed, *arrIP, "world")
	if err != nil {
		t.Fatalf("MutateInsertionPoint array element failed: %v", err)
	}
	arrBytes, _ := io.ReadAll(reqArr.Body)
	if !strings.Contains(string(arrBytes), `"q":"world"`) {
		t.Fatalf("array element was not mutated: %s", string(arrBytes))
	}

	// 2. Trailing whitespace in body preserved + chunked body decoded.
	wsRaw := "POST /echo HTTP/1.1\r\nHost: example.test\r\nContent-Type: text/plain\r\n\r\nhello \n"
	wsParsed, err := ParseRawRequest(wsRaw, "http")
	if err != nil {
		t.Fatalf("ParseRawRequest whitespace failed: %v", err)
	}
	if wsParsed.Body != "hello \n" {
		t.Fatalf("trailing whitespace was stripped: got %q", wsParsed.Body)
	}

	chunkedRaw := "POST /chunked HTTP/1.1\r\nHost: example.test\r\nTransfer-Encoding: chunked\r\n\r\n3\r\nabc\r\n0\r\n\r\n"
	chunkedParsed, err := ParseRawRequest(chunkedRaw, "http")
	if err != nil {
		t.Fatalf("ParseRawRequest chunked failed: %v", err)
	}
	if chunkedParsed.Body != "abc" {
		t.Fatalf("expected decoded chunked body 'abc', got %q", chunkedParsed.Body)
	}

	// 3. Header-only HTML reflection must NOT trigger insertion-html-reflection.
	hdrSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		w.Header().Set("X-Reflected", r.URL.Query().Get("q"))
		_, _ = w.Write([]byte("<html><body>static safe body</body></html>"))
	}))
	defer hdrSrv.Close()

	sc := New(2, 5*time.Second)
	hdrRaw := "GET /test?q=abc HTTP/1.1\r\nHost: " + hdrSrv.Listener.Addr().String() + "\r\n\r\n"
	hdrFindings, err := sc.ScanRawRequest(context.Background(), hdrRaw, "http")
	if err != nil {
		t.Fatalf("ScanRawRequest header-only reflection failed: %v", err)
	}
	if len(hdrFindings) != 0 {
		t.Fatalf("expected 0 findings when canary only appears in response header, got %+v", hdrFindings)
	}

	// 4. Unreachable target must return an error instead of (nil, nil).
	badRaw := "GET /x?a=1 HTTP/1.1\r\nHost: 127.0.0.1:1\r\n\r\n"
	if _, err := sc.ScanRawRequest(context.Background(), badRaw, "http"); err == nil {
		t.Fatal("expected error for unreachable target, got nil")
	}
}
