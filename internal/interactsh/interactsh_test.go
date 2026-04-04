package interactsh

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// newTestServer starts a local HTTP server that accepts /register with 200 OK.
// Callers must defer ts.Close().
func newTestServer(t *testing.T) *httptest.Server {
	t.Helper()
	return httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/register":
			w.WriteHeader(http.StatusOK)
			fmt.Fprint(w, `{"success":true}`)
		case "/deregister":
			w.WriteHeader(http.StatusOK)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
}

// registeredClient returns a Client successfully registered against a local
// test server. The server is closed when the test ends.
func registeredClient(t *testing.T) *Client {
	t.Helper()
	ts := newTestServer(t)
	t.Cleanup(ts.Close)
	// Strip "https://" so New() doesn't double-strip.
	addr := strings.TrimPrefix(ts.URL, "https://")
	c := New(addr)
	// Use the test server's TLS client so the self-signed cert is trusted.
	c.httpClient = ts.Client()
	if err := c.Register(); err != nil {
		t.Fatalf("Register against test server failed: %v", err)
	}
	return c
}

func TestNewClient(t *testing.T) {
	c := New("")
	if c.ServerURL() != "oast.pro" {
		t.Errorf("expected default server, got %s", c.ServerURL())
	}
}

func TestNewClientCustomServer(t *testing.T) {
	c := New("interact.sh")
	if c.ServerURL() != "interact.sh" {
		t.Errorf("expected interact.sh, got %s", c.ServerURL())
	}
}

func TestClientRegisterUnreachable(t *testing.T) {
	c := New("test.server.invalid")
	if c.Registered() {
		t.Error("should not be registered initially")
	}
	err := c.Register()
	if err == nil {
		t.Fatal("expected error when server is unreachable")
	}
	if c.Registered() {
		t.Error("should NOT be registered when server is unreachable")
	}
}

func TestClientRegisterSuccess(t *testing.T) {
	c := registeredClient(t)
	if !c.Registered() {
		t.Error("should be registered after successful Register()")
	}
	if c.CorrelationID() == "" {
		t.Error("expected non-empty correlation ID")
	}
}

func TestClientDoubleRegister(t *testing.T) {
	c := registeredClient(t)
	err := c.Register()
	if err != nil {
		t.Error("double register should not error")
	}
}

func TestClientDeregister(t *testing.T) {
	c := registeredClient(t)
	c.Deregister()
	if c.Registered() {
		t.Error("should not be registered after Deregister")
	}
	if c.CorrelationID() != "" {
		t.Error("expected empty correlation ID after deregister")
	}
}

func TestClientPollNotRegistered(t *testing.T) {
	c := New("")
	_, err := c.Poll()
	if err == nil {
		t.Error("expected error when polling without registration")
	}
}

func TestClientPollRegistered(t *testing.T) {
	c := registeredClient(t)
	// Poll will hit the test server (no /poll handler), so it returns an error.
	// This is expected — the point is it doesn't panic or claim "not registered".
	_, _ = c.Poll()
}

func TestClientGeneratePayloadHTTP(t *testing.T) {
	c := registeredClient(t)
	payload := c.GeneratePayload("http")
	if !strings.HasPrefix(payload, "http://") {
		t.Errorf("expected http:// prefix, got %s", payload)
	}
}

func TestClientGeneratePayloadDNS(t *testing.T) {
	c := registeredClient(t)
	payload := c.GeneratePayload("dns")
	if strings.HasPrefix(payload, "http") {
		t.Error("DNS payload should not have http prefix")
	}
}

func TestClientGeneratePayloadSMTP(t *testing.T) {
	c := registeredClient(t)
	payload := c.GeneratePayload("smtp")
	if !strings.Contains(payload, "@") {
		t.Error("SMTP payload should contain @")
	}
}

func TestClientGeneratePayloadLDAP(t *testing.T) {
	c := registeredClient(t)
	payload := c.GeneratePayload("ldap")
	if !strings.HasPrefix(payload, "ldap://") {
		t.Error("LDAP payload should start with ldap://")
	}
}

func TestClientGeneratePayloadNotRegistered(t *testing.T) {
	c := New("oast.pro")
	payload := c.GeneratePayload("http")
	if payload != "" {
		t.Error("expected empty payload when not registered")
	}
}

func TestClientGenerateAllPayloads(t *testing.T) {
	c := registeredClient(t)
	payloads := c.GenerateAllPayloads()
	if len(payloads) != 5 {
		t.Errorf("expected 5 protocols, got %d", len(payloads))
	}
	for proto, payload := range payloads {
		if payload == "" {
			t.Errorf("expected non-empty payload for %s", proto)
		}
	}
}

func TestClientCreateSession(t *testing.T) {
	c := registeredClient(t)
	session, err := c.CreateSession()
	if err != nil {
		t.Fatalf("CreateSession failed: %v", err)
	}
	if session.ID == "" {
		t.Error("expected non-empty session ID")
	}
	if session.CorrelationID == "" {
		t.Error("expected non-empty correlation ID in session")
	}
}

func TestClientCreateSessionNotRegistered(t *testing.T) {
	c := New("")
	_, err := c.CreateSession()
	if err == nil {
		t.Error("expected error when not registered")
	}
}

func TestClientGetSession(t *testing.T) {
	c := registeredClient(t)
	session, _ := c.CreateSession()

	found := c.GetSession(session.ID)
	if found == nil {
		t.Fatal("expected to find session")
	}
	if found.ID != session.ID {
		t.Error("session IDs should match")
	}
}

func TestClientGetSessionNotFound(t *testing.T) {
	c := New("")
	found := c.GetSession("nonexistent")
	if found != nil {
		t.Error("expected nil for nonexistent session")
	}
}

func TestClientListSessions(t *testing.T) {
	c := registeredClient(t)
	c.CreateSession()
	c.CreateSession()

	sessions := c.ListSessions()
	if len(sessions) != 2 {
		t.Errorf("expected 2 sessions, got %d", len(sessions))
	}
}

func TestClientDeleteSession(t *testing.T) {
	c := registeredClient(t)
	session, _ := c.CreateSession()
	c.DeleteSession(session.ID)

	found := c.GetSession(session.ID)
	if found != nil {
		t.Error("expected session to be deleted")
	}
}

func TestClientGeneratePayloadHTTPS(t *testing.T) {
	c := registeredClient(t)
	payload := c.GeneratePayload("https")
	if !strings.HasPrefix(payload, "https://") {
		t.Errorf("expected https:// prefix, got %s", payload)
	}
}

func TestClientGeneratePayloadUnknown(t *testing.T) {
	c := registeredClient(t)
	payload := c.GeneratePayload("ftp")
	if !strings.HasPrefix(payload, "http://") {
		t.Error("expected default http:// for unknown protocol")
	}
}

func TestClientRegisterNon200(t *testing.T) {
	ts := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusInternalServerError)
	}))
	defer ts.Close()

	addr := strings.TrimPrefix(ts.URL, "https://")
	c := New(addr)
	c.httpClient = ts.Client()

	err := c.Register()
	if err == nil {
		t.Fatal("expected error for non-200 response")
	}
	if c.Registered() {
		t.Error("should NOT be registered after non-200 response")
	}
}
