package apiserver

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestNew(t *testing.T) {
	s := New(8899, "127.0.0.1")
	if s == nil {
		t.Fatal("expected non-nil server")
	}
	if s.port != 8899 {
		t.Errorf("port = %d, want 8899", s.port)
	}
	if s.addr != "127.0.0.1" {
		t.Errorf("addr = %q, want 127.0.0.1", s.addr)
	}
}

func TestHandleStatus(t *testing.T) {
	s := New(8899, "127.0.0.1")
	req := httptest.NewRequest(http.MethodGet, "/api/status", nil)
	w := httptest.NewRecorder()

	s.handleStatus(w, req)

	if w.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200", w.Code)
	}

	var body map[string]interface{}
	if err := json.NewDecoder(w.Body).Decode(&body); err != nil {
		t.Fatalf("decode: %v", err)
	}
	if body["server"] != "running" {
		t.Errorf("server = %v, want running", body["server"])
	}
	if body["proxy_running"] != false {
		t.Errorf("proxy_running = %v, want false", body["proxy_running"])
	}
}

func TestHandleStatus_WrongMethod(t *testing.T) {
	s := New(8899, "127.0.0.1")
	req := httptest.NewRequest(http.MethodPost, "/api/status", nil)
	w := httptest.NewRecorder()

	s.handleStatus(w, req)

	if w.Code != http.StatusMethodNotAllowed {
		t.Fatalf("status = %d, want 405", w.Code)
	}
}

func TestHandleRepeat_MissingURL(t *testing.T) {
	s := New(8899, "127.0.0.1")
	body, _ := json.Marshal(repeatRequestBody{Method: "GET"})
	req := httptest.NewRequest(http.MethodPost, "/api/repeat", bytes.NewReader(body))
	w := httptest.NewRecorder()

	s.handleRepeat(w, req)

	if w.Code != http.StatusBadRequest {
		t.Fatalf("status = %d, want 400", w.Code)
	}
}

func TestHandleRepeat_InvalidJSON(t *testing.T) {
	s := New(8899, "127.0.0.1")
	req := httptest.NewRequest(http.MethodPost, "/api/repeat", bytes.NewBufferString("{invalid"))
	w := httptest.NewRecorder()

	s.handleRepeat(w, req)

	if w.Code != http.StatusBadRequest {
		t.Fatalf("status = %d, want 400", w.Code)
	}
}

func TestHandleScan_MissingURL(t *testing.T) {
	s := New(8899, "127.0.0.1")
	body, _ := json.Marshal(scanRequestBody{Profile: "quick"})
	req := httptest.NewRequest(http.MethodPost, "/api/scan", bytes.NewReader(body))
	w := httptest.NewRecorder()

	s.handleScan(w, req)

	if w.Code != http.StatusBadRequest {
		t.Fatalf("status = %d, want 400", w.Code)
	}
}

func TestHandleCrawl_MissingURL(t *testing.T) {
	s := New(8899, "127.0.0.1")
	body, _ := json.Marshal(crawlRequestBody{Depth: 3})
	req := httptest.NewRequest(http.MethodPost, "/api/crawl", bytes.NewReader(body))
	w := httptest.NewRecorder()

	s.handleCrawl(w, req)

	if w.Code != http.StatusBadRequest {
		t.Fatalf("status = %d, want 400", w.Code)
	}
}

func TestHandleHistory_NoProxy(t *testing.T) {
	s := New(8899, "127.0.0.1")
	req := httptest.NewRequest(http.MethodGet, "/api/history", nil)
	w := httptest.NewRecorder()

	s.handleHistory(w, req)

	if w.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200", w.Code)
	}
	var entries []interface{}
	if err := json.NewDecoder(w.Body).Decode(&entries); err != nil {
		t.Fatalf("decode: %v", err)
	}
	if len(entries) != 0 {
		t.Errorf("expected empty history, got %d", len(entries))
	}
}

func TestHandleHistory_QueryParams(t *testing.T) {
	s := New(8899, "127.0.0.1")
	req := httptest.NewRequest(http.MethodGet, "/api/history?limit=10&offset=5", nil)
	w := httptest.NewRecorder()

	s.handleHistory(w, req)

	if w.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200", w.Code)
	}
}

func TestHandleEncode(t *testing.T) {
	s := New(8899, "127.0.0.1")
	body, _ := json.Marshal(encodeRequestBody{Input: "hello", Encoding: "base64"})
	req := httptest.NewRequest(http.MethodPost, "/api/encode", bytes.NewReader(body))
	w := httptest.NewRecorder()

	s.handleEncode(w, req)

	if w.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200", w.Code)
	}
	var result map[string]string
	if err := json.NewDecoder(w.Body).Decode(&result); err != nil {
		t.Fatalf("decode: %v", err)
	}
	if result["result"] != "aGVsbG8=" {
		t.Errorf("result = %q, want aGVsbG8=", result["result"])
	}
}

func TestHandleEncode_MissingInput(t *testing.T) {
	s := New(8899, "127.0.0.1")
	body, _ := json.Marshal(encodeRequestBody{Encoding: "base64"})
	req := httptest.NewRequest(http.MethodPost, "/api/encode", bytes.NewReader(body))
	w := httptest.NewRecorder()

	s.handleEncode(w, req)

	if w.Code != http.StatusBadRequest {
		t.Fatalf("status = %d, want 400", w.Code)
	}
}

func TestHandleDecode(t *testing.T) {
	s := New(8899, "127.0.0.1")
	body, _ := json.Marshal(encodeRequestBody{Input: "aGVsbG8=", Encoding: "base64"})
	req := httptest.NewRequest(http.MethodPost, "/api/decode", bytes.NewReader(body))
	w := httptest.NewRecorder()

	s.handleDecode(w, req)

	if w.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200", w.Code)
	}
	var result map[string]string
	if err := json.NewDecoder(w.Body).Decode(&result); err != nil {
		t.Fatalf("decode: %v", err)
	}
	if result["result"] != "hello" {
		t.Errorf("result = %q, want hello", result["result"])
	}
}

func TestHandleDecode_MissingInput(t *testing.T) {
	s := New(8899, "127.0.0.1")
	body, _ := json.Marshal(encodeRequestBody{Encoding: "base64"})
	req := httptest.NewRequest(http.MethodPost, "/api/decode", bytes.NewReader(body))
	w := httptest.NewRecorder()

	s.handleDecode(w, req)

	if w.Code != http.StatusBadRequest {
		t.Fatalf("status = %d, want 400", w.Code)
	}
}

func TestHandleReport_JSON(t *testing.T) {
	s := New(8899, "127.0.0.1")
	body, _ := json.Marshal(reportRequestBody{
		Format: "json",
		Title:  "Test Report",
		Target: "https://example.com",
	})
	req := httptest.NewRequest(http.MethodPost, "/api/report", bytes.NewReader(body))
	w := httptest.NewRecorder()

	s.handleReport(w, req)

	if w.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200", w.Code)
	}
	ct := w.Header().Get("Content-Type")
	if ct != "application/json" {
		t.Errorf("content-type = %q, want application/json", ct)
	}
}

func TestHandleReport_HTML(t *testing.T) {
	s := New(8899, "127.0.0.1")
	body, _ := json.Marshal(reportRequestBody{
		Format: "html",
		Title:  "Test Report",
	})
	req := httptest.NewRequest(http.MethodPost, "/api/report", bytes.NewReader(body))
	w := httptest.NewRecorder()

	s.handleReport(w, req)

	if w.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200", w.Code)
	}
	ct := w.Header().Get("Content-Type")
	if ct != "text/html" {
		t.Errorf("content-type = %q, want text/html", ct)
	}
}

func TestHandleReport_CSV(t *testing.T) {
	s := New(8899, "127.0.0.1")
	body, _ := json.Marshal(reportRequestBody{Format: "csv"})
	req := httptest.NewRequest(http.MethodPost, "/api/report", bytes.NewReader(body))
	w := httptest.NewRecorder()

	s.handleReport(w, req)

	if w.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200", w.Code)
	}
}

func TestHandleProxyStop_NotRunning(t *testing.T) {
	s := New(8899, "127.0.0.1")
	req := httptest.NewRequest(http.MethodPost, "/api/proxy/stop", nil)
	w := httptest.NewRecorder()

	s.handleProxyStop(w, req)

	if w.Code != http.StatusConflict {
		t.Fatalf("status = %d, want 409", w.Code)
	}
}

func TestHandleScanFindings_Empty(t *testing.T) {
	// Reset global state.
	lastScanFindingsMu.Lock()
	lastScanFindings = nil
	lastScanFindingsMu.Unlock()

	s := New(8899, "127.0.0.1")
	req := httptest.NewRequest(http.MethodGet, "/api/scan/findings", nil)
	w := httptest.NewRecorder()

	s.handleScanFindings(w, req)

	if w.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200", w.Code)
	}
	var findings []interface{}
	if err := json.NewDecoder(w.Body).Decode(&findings); err != nil {
		t.Fatalf("decode: %v", err)
	}
	if len(findings) != 0 {
		t.Errorf("expected empty findings, got %d", len(findings))
	}
}

func TestCORSMiddleware(t *testing.T) {
	s := New(8899, "127.0.0.1")
	s.SetAllowedOrigins([]string{"https://dash.example"})
	handler := s.corsMiddleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))

	req := httptest.NewRequest(http.MethodGet, "/", nil)
	req.Header.Set("Origin", "https://dash.example")
	w := httptest.NewRecorder()
	handler.ServeHTTP(w, req)
	if w.Header().Get("Access-Control-Allow-Origin") != "https://dash.example" {
		t.Error("configured origin not allowed")
	}

	req = httptest.NewRequest(http.MethodGet, "/", nil)
	req.Header.Set("Origin", "https://evil.example")
	w = httptest.NewRecorder()
	handler.ServeHTTP(w, req)
	if got := w.Header().Get("Access-Control-Allow-Origin"); got != "" {
		t.Errorf("unlisted origin got Access-Control-Allow-Origin %q", got)
	}
}

func TestCORSMiddleware_Options(t *testing.T) {
	s := New(8899, "127.0.0.1")
	s.SetAllowedOrigins([]string{"https://dash.example"})
	handler := s.corsMiddleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))

	req := httptest.NewRequest(http.MethodOptions, "/", nil)
	req.Header.Set("Origin", "https://dash.example")
	w := httptest.NewRecorder()
	handler.ServeHTTP(w, req)
	if w.Code != http.StatusNoContent {
		t.Fatalf("OPTIONS status = %d, want 204", w.Code)
	}

	req = httptest.NewRequest(http.MethodOptions, "/", nil)
	req.Header.Set("Origin", "https://evil.example")
	w = httptest.NewRecorder()
	handler.ServeHTTP(w, req)
	if w.Code != http.StatusForbidden {
		t.Fatalf("preflight from an unlisted origin: status %d, want 403", w.Code)
	}
}

func TestAPIRequiresToken(t *testing.T) {
	s := New(8899, "127.0.0.1")
	s.SetToken("s3cret")
	h := s.Handler()

	do := func(host, auth string) int {
		req := httptest.NewRequest(http.MethodGet, "/api/status", nil)
		req.Host = host
		if auth != "" {
			req.Header.Set("Authorization", auth)
		}
		w := httptest.NewRecorder()
		h.ServeHTTP(w, req)
		return w.Code
	}
	if c := do("127.0.0.1:8899", ""); c != http.StatusUnauthorized {
		t.Errorf("no token: %d, want 401", c)
	}
	if c := do("127.0.0.1:8899", "Bearer wrong"); c != http.StatusUnauthorized {
		t.Errorf("wrong token: %d, want 401", c)
	}
	if c := do("localhost:8899", "Bearer s3cret"); c != http.StatusOK {
		t.Errorf("right token: %d, want 200", c)
	}
	// A DNS-rebinding page reaches 127.0.0.1 under its own host name.
	if c := do("attacker.example:8899", "Bearer s3cret"); c != http.StatusForbidden {
		t.Errorf("foreign Host on a loopback listener: %d, want 403", c)
	}

	s.SetToken("")
	if s.Token() != "s3cret" {
		t.Error("an empty token must not replace the current one")
	}
	if New(1, "127.0.0.1").Token() == New(1, "127.0.0.1").Token() {
		t.Error("generated tokens should differ")
	}
}

func TestHandleEncode_DefaultEncoding(t *testing.T) {
	s := New(8899, "127.0.0.1")
	body, _ := json.Marshal(encodeRequestBody{Input: "test"})
	req := httptest.NewRequest(http.MethodPost, "/api/encode", bytes.NewReader(body))
	w := httptest.NewRecorder()

	s.handleEncode(w, req)

	if w.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200", w.Code)
	}
}
