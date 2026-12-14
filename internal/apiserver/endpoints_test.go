package apiserver

import (
	"bytes"
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"

	"github.com/loudmumble/pry/internal/tracker"
)

func TestHandleReport_UsesTrackerWithoutFalsePositives(t *testing.T) {
	s := New(8899, "127.0.0.1")
	defer s.Stop()
	tr, err := s.openTracker()
	if err != nil {
		t.Fatal(err)
	}
	for _, iss := range []tracker.Issue{
		{CheckName: "sqli-error", Severity: "high", URL: "http://t/a", Description: "real"},
		{CheckName: "xss-reflected", Severity: "medium", URL: "http://t/b", Description: "noise", Status: tracker.StatusFalsePositive},
	} {
		if err := tr.CreateIssue(iss); err != nil {
			t.Fatal(err)
		}
	}

	req := httptest.NewRequest(http.MethodPost, "/api/report", strings.NewReader(`{"format":"json"}`))
	w := httptest.NewRecorder()
	s.handleReport(w, req)
	if w.Code != http.StatusOK {
		t.Fatalf("status = %d: %s", w.Code, w.Body)
	}
	out := w.Body.String()
	if !strings.Contains(out, "sqli-error") {
		t.Errorf("tracked issue missing from report: %s", out)
	}
	if strings.Contains(out, "xss-reflected") {
		t.Errorf("false positive included in report: %s", out)
	}

	// Issues given in the body replace the tracker's.
	body, _ := json.Marshal(reportRequestBody{Format: "json", Issues: []tracker.Issue{{CheckName: "given", Severity: "low"}}})
	w = httptest.NewRecorder()
	s.handleReport(w, httptest.NewRequest(http.MethodPost, "/api/report", bytes.NewReader(body)))
	if !strings.Contains(w.Body.String(), "given") || strings.Contains(w.Body.String(), "sqli-error") {
		t.Errorf("body issues not used: %s", w.Body)
	}

	w = httptest.NewRecorder()
	s.handleReport(w, httptest.NewRequest(http.MethodPost, "/api/report", strings.NewReader(`{"format":"pdf"}`)))
	if w.Code != http.StatusBadRequest {
		t.Errorf("unknown format: status = %d, want 400", w.Code)
	}
}

func freePort(t *testing.T) int {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	return l.Addr().(*net.TCPAddr).Port
}

func TestHandleProxyStart_Options(t *testing.T) {
	s := New(8899, "127.0.0.1")
	defer s.Stop()

	for _, bad := range []string{`{"port":70000}`, `{"scope":["("]}`, `{"upstream":"localhost"}`, `not json`} {
		w := httptest.NewRecorder()
		s.handleProxyStart(w, httptest.NewRequest(http.MethodPost, "/api/proxy/start", strings.NewReader(bad)))
		if w.Code != http.StatusBadRequest {
			t.Errorf("%s: status = %d, want 400", bad, w.Code)
		}
	}

	port := freePort(t)
	w := httptest.NewRecorder()
	s.handleProxyStart(w, httptest.NewRequest(http.MethodPost, "/api/proxy/start",
		strings.NewReader(`{"port":`+strconv.Itoa(port)+`,"scope":["in-scope\\.test"]}`)))
	if w.Code != http.StatusOK {
		t.Fatalf("start: status = %d: %s", w.Code, w.Body)
	}
	var resp map[string]string
	json.NewDecoder(w.Body).Decode(&resp)
	if want := "127.0.0.1:" + strconv.Itoa(port); resp["address"] != want {
		t.Errorf("address = %q, want %q", resp["address"], want)
	}
	if !s.proxy.ScopeEnforced() {
		t.Error("scope given but not enforced")
	}

	w = httptest.NewRecorder()
	s.handleProxyStart(w, httptest.NewRequest(http.MethodPost, "/api/proxy/start", nil))
	if w.Code != http.StatusConflict {
		t.Errorf("second start: status = %d, want 409", w.Code)
	}
}
