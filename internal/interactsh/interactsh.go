// Package interactsh implements an Interactsh OOB testing client.
package interactsh

import (
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"strings"
	"sync"
	"time"
)

// Interaction represents an OOB callback event.
type Interaction struct {
	Protocol      string    `json:"protocol"`
	FullID        string    `json:"full_id"`
	RawRequest    string    `json:"raw_request"`
	RawResponse   string    `json:"raw_response"`
	RemoteAddress string    `json:"remote_address"`
	Timestamp     time.Time `json:"timestamp"`
}

// Session represents an Interactsh OOB session.
type Session struct {
	ID            string        `json:"id"`
	ServerURL     string        `json:"server_url"`
	CorrelationID string        `json:"correlation_id"`
	CreatedAt     time.Time     `json:"created_at"`
	Interactions  []Interaction `json:"interactions"`
}

// Client is the Interactsh OOB testing client.
type Client struct {
	mu            sync.RWMutex
	serverURL     string
	registered    bool
	correlationID string
	secretKey     string
	sessions      map[string]*Session
}

// New creates a new Interactsh client.
func New(serverURL string) *Client {
	if serverURL == "" {
		serverURL = "oast.pro"
	}
	return &Client{
		serverURL: serverURL,
		sessions:  make(map[string]*Session),
	}
}

// Register initializes the client with the server.
func (c *Client) Register() error {
	c.mu.Lock()
	defer c.mu.Unlock()

	if c.registered {
		return nil
	}

	correlationID, err := generateRandomID(16)
	if err != nil {
		return fmt.Errorf("failed to generate correlation ID: %w", err)
	}
	secretKey, err := generateRandomID(16)
	if err != nil {
		return fmt.Errorf("failed to generate secret key: %w", err)
	}

	c.correlationID = correlationID
	c.secretKey = secretKey
	c.registered = true

	return nil
}

// Deregister clears the client registration.
func (c *Client) Deregister() {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.registered = false
	c.correlationID = ""
	c.secretKey = ""
}

// Registered returns the registration state.
func (c *Client) Registered() bool {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.registered
}

// CorrelationID returns the current correlation ID.
func (c *Client) CorrelationID() string {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.correlationID
}

// ServerURL returns the server URL.
func (c *Client) ServerURL() string {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.serverURL
}

// Poll simulates polling for interactions.
// In a real implementation, this would make HTTP requests to the interactsh server.
func (c *Client) Poll() ([]Interaction, error) {
	c.mu.RLock()
	defer c.mu.RUnlock()
	if !c.registered {
		return nil, fmt.Errorf("client not registered")
	}
	// Returns empty in standalone mode
	return nil, nil
}

// GeneratePayload creates a payload URL for a given protocol.
func (c *Client) GeneratePayload(protocol string) string {
	c.mu.RLock()
	defer c.mu.RUnlock()

	if !c.registered || c.correlationID == "" {
		return ""
	}

	subdomain, _ := generateRandomID(8)
	base := fmt.Sprintf("%s.%s.%s", subdomain, c.correlationID, c.serverURL)

	switch strings.ToLower(protocol) {
	case "http":
		return fmt.Sprintf("http://%s", base)
	case "https":
		return fmt.Sprintf("https://%s", base)
	case "dns":
		return base
	case "smtp":
		return fmt.Sprintf("test@%s", base)
	case "ldap":
		return fmt.Sprintf("ldap://%s", base)
	default:
		return fmt.Sprintf("http://%s", base)
	}
}

// GenerateAllPayloads creates payloads for all supported protocols.
func (c *Client) GenerateAllPayloads() map[string]string {
	protocols := []string{"http", "dns", "smtp", "ldap"}
	payloads := make(map[string]string, len(protocols))
	for _, proto := range protocols {
		payloads[proto] = c.GeneratePayload(proto)
	}
	return payloads
}

// CreateSession creates a new OOB session.
func (c *Client) CreateSession() (*Session, error) {
	c.mu.Lock()
	defer c.mu.Unlock()

	if !c.registered {
		return nil, fmt.Errorf("client not registered")
	}

	id, err := generateRandomID(8)
	if err != nil {
		return nil, err
	}

	session := &Session{
		ID:            id,
		ServerURL:     c.serverURL,
		CorrelationID: c.correlationID,
		CreatedAt:     time.Now(),
	}

	c.sessions[id] = session
	return session, nil
}

// GetSession retrieves a session by ID.
func (c *Client) GetSession(id string) *Session {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.sessions[id]
}

// ListSessions returns all sessions.
func (c *Client) ListSessions() []*Session {
	c.mu.RLock()
	defer c.mu.RUnlock()
	result := make([]*Session, 0, len(c.sessions))
	for _, s := range c.sessions {
		result = append(result, s)
	}
	return result
}

// DeleteSession removes a session.
func (c *Client) DeleteSession(id string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	delete(c.sessions, id)
}

func generateRandomID(length int) (string, error) {
	b := make([]byte, length)
	_, err := rand.Read(b)
	if err != nil {
		return "", err
	}
	return hex.EncodeToString(b)[:length], nil
}
