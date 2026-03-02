package interactsh

import (
	"strings"
	"testing"
)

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

func TestClientRegister(t *testing.T) {
	c := New("test.server")
	if c.Registered() {
		t.Error("should not be registered initially")
	}
	err := c.Register()
	if err != nil {
		t.Fatalf("Register failed: %v", err)
	}
	if !c.Registered() {
		t.Error("should be registered after Register()")
	}
	if c.CorrelationID() == "" {
		t.Error("expected non-empty correlation ID")
	}
}

func TestClientDoubleRegister(t *testing.T) {
	c := New("")
	c.Register()
	err := c.Register()
	if err != nil {
		t.Error("double register should not error")
	}
}

func TestClientDeregister(t *testing.T) {
	c := New("")
	c.Register()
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
	c := New("")
	c.Register()
	interactions, err := c.Poll()
	if err != nil {
		t.Fatalf("Poll failed: %v", err)
	}
	if interactions != nil {
		t.Error("expected nil interactions in standalone mode")
	}
}

func TestClientGeneratePayloadHTTP(t *testing.T) {
	c := New("oast.pro")
	c.Register()
	payload := c.GeneratePayload("http")
	if !strings.HasPrefix(payload, "http://") {
		t.Errorf("expected http:// prefix, got %s", payload)
	}
	if !strings.Contains(payload, "oast.pro") {
		t.Error("expected server URL in payload")
	}
}

func TestClientGeneratePayloadDNS(t *testing.T) {
	c := New("oast.pro")
	c.Register()
	payload := c.GeneratePayload("dns")
	if strings.HasPrefix(payload, "http") {
		t.Error("DNS payload should not have http prefix")
	}
	if !strings.Contains(payload, "oast.pro") {
		t.Error("expected server URL in payload")
	}
}

func TestClientGeneratePayloadSMTP(t *testing.T) {
	c := New("oast.pro")
	c.Register()
	payload := c.GeneratePayload("smtp")
	if !strings.Contains(payload, "@") {
		t.Error("SMTP payload should contain @")
	}
}

func TestClientGeneratePayloadLDAP(t *testing.T) {
	c := New("oast.pro")
	c.Register()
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
	c := New("oast.pro")
	c.Register()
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
	c := New("")
	c.Register()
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
	c := New("")
	c.Register()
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
	c := New("")
	c.Register()
	c.CreateSession()
	c.CreateSession()

	sessions := c.ListSessions()
	if len(sessions) != 2 {
		t.Errorf("expected 2 sessions, got %d", len(sessions))
	}
}

func TestClientDeleteSession(t *testing.T) {
	c := New("")
	c.Register()
	session, _ := c.CreateSession()
	c.DeleteSession(session.ID)

	found := c.GetSession(session.ID)
	if found != nil {
		t.Error("expected session to be deleted")
	}
}

func TestClientGeneratePayloadHTTPS(t *testing.T) {
	c := New("oast.pro")
	c.Register()
	payload := c.GeneratePayload("https")
	if !strings.HasPrefix(payload, "https://") {
		t.Errorf("expected https:// prefix, got %s", payload)
	}
}

func TestClientGeneratePayloadUnknown(t *testing.T) {
	c := New("oast.pro")
	c.Register()
	payload := c.GeneratePayload("ftp")
	if !strings.HasPrefix(payload, "http://") {
		t.Error("expected default http:// for unknown protocol")
	}
}
