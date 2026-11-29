// Package interactsh implements an Interactsh OOB testing client.
package interactsh

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"net/http"
	"strings"
	"sync"
	"time"
)

// Interaction represents an OOB callback event.
type Interaction struct {
	Protocol      string    `json:"protocol"`
	FullID        string    `json:"full-id"`
	UniqueID      string    `json:"unique-id"`
	RawRequest    string    `json:"raw-request"`
	RawResponse   string    `json:"raw-response"`
	RemoteAddress string    `json:"remote-address"`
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

// Client is the Interactsh OOB testing client with real RSA-based registration and polling.
type Client struct {
	mu              sync.RWMutex
	serverURL       string
	registered      bool
	serverConnected bool // true only when server responded with 200
	correlationID   string
	secretKey       string
	sessions        map[string]*Session
	// payloadIndex maps a payload subdomain token to the session ID that generated it,
	// enabling O(1) dispatch of polled interactions instead of iterating all sessions.
	payloadIndex map[string]string
	privateKey   *rsa.PrivateKey
	publicKeyPEM string
	httpClient   *http.Client
}

// New creates a new Interactsh client.
func New(serverURL string) *Client {
	if serverURL == "" {
		serverURL = "oast.pro"
	}
	// Strip protocol prefix for consistent internal use
	serverURL = strings.TrimPrefix(serverURL, "https://")
	serverURL = strings.TrimPrefix(serverURL, "http://")

	return &Client{
		serverURL:    serverURL,
		sessions:     make(map[string]*Session),
		payloadIndex: make(map[string]string),
		httpClient: &http.Client{
			Timeout: 15 * time.Second,
		},
	}
}

// registerPayload is the JSON sent to the server for registration.
type registerPayload struct {
	PublicKey     string `json:"public-key"`
	SecretKey     string `json:"secret-key"`
	CorrelationID string `json:"correlation-id"`
}

// registerResponse is the JSON returned by the server.
type registerResponse struct {
	Success       bool   `json:"success"`
	Message       string `json:"message"`
	CorrelationID string `json:"correlation-id"`
}

// pollResponse is the JSON returned when polling for interactions.
type pollResponse struct {
	Data   []string `json:"data"`
	Extra  []string `json:"extra"`
	AESKey string   `json:"aes_key"`
}

// Register initializes the client with the server using RSA key exchange.
func (c *Client) Register() error {
	c.mu.Lock()
	defer c.mu.Unlock()

	if c.registered {
		return nil
	}

	// Generate RSA key pair (2048-bit)
	privKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		return fmt.Errorf("generate RSA key: %w", err)
	}
	c.privateKey = privKey

	// Encode public key as PEM
	pubKeyDER, err := x509.MarshalPKIXPublicKey(&privKey.PublicKey)
	if err != nil {
		return fmt.Errorf("marshal public key: %w", err)
	}
	pubKeyPEM := pem.EncodeToMemory(&pem.Block{
		Type:  "PUBLIC KEY",
		Bytes: pubKeyDER,
	})
	c.publicKeyPEM = string(pubKeyPEM)

	// Generate correlation ID and secret key
	correlationID, err := generateRandomID(20)
	if err != nil {
		return fmt.Errorf("generate correlation ID: %w", err)
	}
	secretKey, err := generateRandomID(32)
	if err != nil {
		return fmt.Errorf("generate secret key: %w", err)
	}

	c.correlationID = correlationID
	c.secretKey = secretKey

	// Register with server
	payload := registerPayload{
		PublicKey:     base64.StdEncoding.EncodeToString(pubKeyPEM),
		SecretKey:     secretKey,
		CorrelationID: correlationID,
	}

	body, err := json.Marshal(payload)
	if err != nil {
		return fmt.Errorf("marshal register payload: %w", err)
	}

	url := fmt.Sprintf("https://%s/register", c.serverURL)
	resp, err := c.httpClient.Post(url, "application/json", strings.NewReader(string(body)))
	if err != nil {
		c.registered = false
		c.serverConnected = false
		return fmt.Errorf("register request failed: %w", err)
	}
	defer func() {
		io.Copy(io.Discard, resp.Body) //nolint:errcheck
		resp.Body.Close()
	}()

	if resp.StatusCode != http.StatusOK {
		c.registered = false
		c.serverConnected = false
		return fmt.Errorf("register returned status %d", resp.StatusCode)
	}

	c.registered = true
	c.serverConnected = true
	return nil
}

// Deregister clears the client registration with the server.
func (c *Client) Deregister() {
	c.mu.Lock()
	defer c.mu.Unlock()

	if c.registered && c.correlationID != "" {
		// Send deregister request (best effort)
		payload := map[string]string{
			"correlation-id": c.correlationID,
			"secret-key":     c.secretKey,
		}
		body, _ := json.Marshal(payload)
		url := fmt.Sprintf("https://%s/deregister", c.serverURL)
		req, _ := http.NewRequest("POST", url, strings.NewReader(string(body)))
		if req != nil {
			req.Header.Set("Content-Type", "application/json")
			if resp, err := c.httpClient.Do(req); err == nil && resp.Body != nil {
				resp.Body.Close()
			}
		}
	}

	c.registered = false
	c.correlationID = ""
	c.secretKey = ""
	c.privateKey = nil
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

// Poll contacts the Interactsh server to retrieve pending OOB interactions.
// Interactions are encrypted with AES using the RSA-exchanged key and decrypted locally.
func (c *Client) Poll() ([]Interaction, error) {
	c.mu.RLock()
	correlationID := c.correlationID
	secretKey := c.secretKey
	privKey := c.privateKey
	registered := c.registered
	c.mu.RUnlock()

	if !registered {
		return nil, fmt.Errorf("client not registered")
	}
	if privKey == nil {
		// Locally registered only, no server to poll
		return nil, nil
	}

	url := fmt.Sprintf("https://%s/poll?id=%s&secret=%s", c.serverURL, correlationID, secretKey)
	resp, err := c.httpClient.Get(url)
	if err != nil {
		return nil, fmt.Errorf("poll request failed: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("poll returned status %d", resp.StatusCode)
	}

	respBody, err := io.ReadAll(io.LimitReader(resp.Body, 10<<20))
	if err != nil {
		return nil, fmt.Errorf("read poll response: %w", err)
	}

	var pollResp pollResponse
	if err := json.Unmarshal(respBody, &pollResp); err != nil {
		return nil, fmt.Errorf("parse poll response: %w", err)
	}

	if len(pollResp.Data) == 0 {
		return nil, nil
	}

	// Decrypt AES key using RSA private key
	aesKeyEncrypted, err := base64.StdEncoding.DecodeString(pollResp.AESKey)
	if err != nil {
		return nil, fmt.Errorf("decode AES key: %w", err)
	}

	aesKey, err := rsa.DecryptOAEP(sha256.New(), rand.Reader, privKey, aesKeyEncrypted, nil)
	if err != nil {
		return nil, fmt.Errorf("decrypt AES key: %w", err)
	}

	// Decrypt each interaction using AES-CFB
	var interactions []Interaction
	for _, encData := range pollResp.Data {
		decrypted, err := decryptAESCFB(aesKey, encData)
		if err != nil {
			continue // Skip malformed entries
		}

		var interaction Interaction
		if err := json.Unmarshal(decrypted, &interaction); err != nil {
			continue
		}
		interactions = append(interactions, interaction)
	}

	// Dispatch interactions to the correct session via subdomain map lookup.
	// If a subdomain is indexed to a specific session, only that session receives
	// the interaction. Unindexed interactions are broadcast to all sessions (backward compat).
	c.mu.Lock()
	for _, interaction := range interactions {
		subdomain := extractSubdomain(interaction.FullID)
		if sessionID, ok := c.payloadIndex[subdomain]; ok {
			if session, exists := c.sessions[sessionID]; exists {
				session.Interactions = append(session.Interactions, interaction)
			}
		} else {
			// No index entry -- broadcast to all sessions.
			for _, session := range c.sessions {
				session.Interactions = append(session.Interactions, interaction)
			}
		}
	}
	c.mu.Unlock()

	return interactions, nil
}

// decryptAESCFB decrypts base64-encoded AES-CFB encrypted data.
func decryptAESCFB(key []byte, encDataB64 string) ([]byte, error) {
	encData, err := base64.StdEncoding.DecodeString(encDataB64)
	if err != nil {
		return nil, err
	}

	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}

	if len(encData) < aes.BlockSize {
		return nil, fmt.Errorf("ciphertext too short")
	}

	iv := encData[:aes.BlockSize]
	ciphertext := encData[aes.BlockSize:]

	stream := cipher.NewCFBDecrypter(block, iv)
	stream.XORKeyStream(ciphertext, ciphertext)

	return ciphertext, nil
}

// GeneratePayload creates a payload URL for a given protocol.
func (c *Client) GeneratePayload(protocol string) string {
	return c.GeneratePayloadForSession(protocol, "")
}

// GeneratePayloadForSession creates a payload URL and associates the subdomain token
// with the given session ID for targeted interaction dispatch during Poll.
func (c *Client) GeneratePayloadForSession(protocol string, sessionID string) string {
	c.mu.Lock()
	defer c.mu.Unlock()

	if !c.registered || c.correlationID == "" {
		return ""
	}

	subdomain, err := generateRandomID(8)
	if err != nil {
		return ""
	}

	// Index this subdomain to the session so Poll can dispatch via map lookup.
	if sessionID != "" {
		c.payloadIndex[subdomain] = sessionID
	}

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
	protocols := []string{"http", "https", "dns", "smtp", "ldap"}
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

// DeleteSession removes a session and cleans up its payload index entries.
func (c *Client) DeleteSession(id string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	delete(c.sessions, id)
	// Remove all payload index entries pointing to this session.
	for subdomain, sid := range c.payloadIndex {
		if sid == id {
			delete(c.payloadIndex, subdomain)
		}
	}
}

// extractSubdomain extracts the leading subdomain token from an interaction's FullID.
// Interactsh FullIDs have the form "subdomain.correlationID.server" — we want the first
// dot-separated segment so we can look it up in the payloadIndex map.
func extractSubdomain(fullID string) string {
	if idx := strings.Index(fullID, "."); idx > 0 {
		return fullID[:idx]
	}
	return fullID
}

func generateRandomID(length int) (string, error) {
	b := make([]byte, length)
	_, err := rand.Read(b)
	if err != nil {
		return "", err
	}
	return hex.EncodeToString(b)[:length], nil
}
