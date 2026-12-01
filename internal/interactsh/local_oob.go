package interactsh

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"
)

// LocalOOBConfig configures an in-process HTTP callback listener for
// out-of-band (OOB) testing in air-gapped or internal environments where
// third-party Interactsh servers cannot be used.
type LocalOOBConfig struct {
	// ListenAddr is the local bind address (e.g. "127.0.0.1:0" or "0.0.0.0:8889").
	// Defaults to "127.0.0.1:0" (ephemeral port).
	ListenAddr string
	// PublicBaseURL overrides the externally reachable base URL embedded in
	// generated payloads (e.g. "http://10.0.0.5:8889"). When empty, the
	// listener's own address is used.
	PublicBaseURL string
	// MaxInteractions caps the in-memory ring buffer. Defaults to 1000.
	MaxInteractions int
}

// LocalOOBServer is a lightweight, zero-dependency HTTP callback listener that
// correlates incoming out-of-band requests back to unique per-test tokens.
type LocalOOBServer struct {
	cfg    LocalOOBConfig
	ln     net.Listener
	server *http.Server

	mu           sync.RWMutex
	interactions []Interaction
	byToken      map[string][]Interaction
	waiters      map[string][]chan Interaction
	closed       bool
}

// StartLocalOOB starts a new in-process OOB HTTP callback listener.
func StartLocalOOB(cfg LocalOOBConfig) (*LocalOOBServer, error) {
	if cfg.ListenAddr == "" {
		cfg.ListenAddr = "127.0.0.1:0"
	}
	if cfg.MaxInteractions <= 0 {
		cfg.MaxInteractions = 1000
	}

	ln, err := net.Listen("tcp", cfg.ListenAddr)
	if err != nil {
		return nil, fmt.Errorf("local oob listen %s: %w", cfg.ListenAddr, err)
	}

	s := &LocalOOBServer{
		cfg:     cfg,
		ln:      ln,
		byToken: make(map[string][]Interaction),
		waiters: make(map[string][]chan Interaction),
	}

	mux := http.NewServeMux()
	mux.HandleFunc("/", s.handleCallback)

	s.server = &http.Server{
		Handler:           mux,
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       10 * time.Second,
		WriteTimeout:      10 * time.Second,
		IdleTimeout:       30 * time.Second,
	}

	go func() {
		_ = s.server.Serve(ln)
	}()

	return s, nil
}

// Addr returns the listener's bound host:port.
func (s *LocalOOBServer) Addr() string {
	return s.ln.Addr().String()
}

// BaseURL returns the base URL used when generating callback payloads.
func (s *LocalOOBServer) BaseURL() string {
	if base := strings.TrimRight(strings.TrimSpace(s.cfg.PublicBaseURL), "/"); base != "" {
		return base
	}
	return "http://" + s.ln.Addr().String()
}

// GenerateToken creates a cryptographically random 12-byte hex correlation token.
func (s *LocalOOBServer) GenerateToken() string {
	var b [12]byte
	_, _ = rand.Read(b[:])
	return hex.EncodeToString(b[:])
}

// GeneratePayloadURL returns a fresh correlation token and its callback URL.
func (s *LocalOOBServer) GeneratePayloadURL(tag string) (token string, callbackURL string) {
	token = s.GenerateToken()
	cleanTag := sanitizeOOBTag(tag)
	if cleanTag != "" {
		return token, fmt.Sprintf("%s/oob/%s/%s", s.BaseURL(), token, cleanTag)
	}
	return token, fmt.Sprintf("%s/oob/%s", s.BaseURL(), token)
}

func sanitizeOOBTag(tag string) string {
	var b strings.Builder
	for _, r := range tag {
		if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '-' || r == '_' {
			b.WriteRune(r)
		}
	}
	return b.String()
}

func (s *LocalOOBServer) handleCallback(w http.ResponseWriter, r *http.Request) {
	body, _ := io.ReadAll(io.LimitReader(r.Body, 64<<10))
	_ = r.Body.Close()

	token := extractOOBToken(r.URL.Path, r.URL.Query().Get("token"))
	var rawReq strings.Builder
	fmt.Fprintf(&rawReq, "%s %s %s\r\nHost: %s\r\n", r.Method, r.URL.RequestURI(), r.Proto, r.Host)
	for k, vals := range r.Header {
		for _, v := range vals {
			fmt.Fprintf(&rawReq, "%s: %s\r\n", k, v)
		}
	}
	rawReq.WriteString("\r\n")
	rawReq.Write(body)

	ix := Interaction{
		Protocol:      "http",
		UniqueID:      token,
		FullID:        r.URL.Path,
		RawRequest:    rawReq.String(),
		RawResponse:   "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n\r\nok",
		RemoteAddress: r.RemoteAddr,
		Timestamp:     time.Now().UTC(),
	}

	s.record(token, ix)

	w.Header().Set("Content-Type", "text/plain")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write([]byte("ok"))
}

func extractOOBToken(path, queryToken string) string {
	if queryToken != "" {
		return queryToken
	}
	trimmed := strings.TrimPrefix(path, "/")
	parts := strings.Split(trimmed, "/")
	if len(parts) >= 2 && parts[0] == "oob" && parts[1] != "" {
		return parts[1]
	}
	if len(parts) >= 1 && parts[0] != "" {
		return parts[0]
	}
	return ""
}

func (s *LocalOOBServer) record(token string, ix Interaction) {
	s.mu.Lock()
	defer s.mu.Unlock()

	if len(s.interactions) >= s.cfg.MaxInteractions {
		// Evict oldest interaction while keeping slice capacity stable.
		copy(s.interactions, s.interactions[1:])
		s.interactions[len(s.interactions)-1] = ix
	} else {
		s.interactions = append(s.interactions, ix)
	}

	if token != "" {
		s.byToken[token] = append(s.byToken[token], ix)
		if chs, ok := s.waiters[token]; ok {
			for _, ch := range chs {
				select {
				case ch <- ix:
				default:
				}
			}
			delete(s.waiters, token)
		}
	}
}

// Interactions returns a copy of all captured interactions.
func (s *LocalOOBServer) Interactions() []Interaction {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]Interaction, len(s.interactions))
	copy(out, s.interactions)
	return out
}

// InteractionsFor returns a copy of all captured interactions for a given token.
func (s *LocalOOBServer) InteractionsFor(token string) []Interaction {
	s.mu.RLock()
	defer s.mu.RUnlock()
	list := s.byToken[token]
	out := make([]Interaction, len(list))
	copy(out, list)
	return out
}

// WaitFor blocks until an interaction arrives for token or ctx is cancelled.
func (s *LocalOOBServer) WaitFor(ctx context.Context, token string) (Interaction, bool) {
	s.mu.Lock()
	if list := s.byToken[token]; len(list) > 0 {
		ix := list[0]
		s.mu.Unlock()
		return ix, true
	}
	ch := make(chan Interaction, 1)
	s.waiters[token] = append(s.waiters[token], ch)
	s.mu.Unlock()

	select {
	case ix := <-ch:
		return ix, true
	case <-ctx.Done():
		return Interaction{}, false
	}
}

// Close shuts down the local OOB listener cleanly.
func (s *LocalOOBServer) Close() error {
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return nil
	}
	s.closed = true
	s.mu.Unlock()

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	return s.server.Shutdown(ctx)
}
