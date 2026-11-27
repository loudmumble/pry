package main

import (
	"encoding/base64"
	"fmt"
	"strings"
	"sync"
	"time"

	"github.com/loudmumble/pry/pkg/proxy"
	"github.com/wailsapp/wails/v2/pkg/runtime"
)

// WebSocket repeater: connections the user opens by hand to write, edit and
// re-send frames. Frames in both directions arrive as "wsrepeater:frame"
// events (proxy.WSSessionFrame); "wsrepeater:closed" carries
// {session_id, reason} when a session ends.

var wsRepeater = struct {
	sync.Mutex
	sessions map[string]*proxy.WSSession
	next     int
}{sessions: make(map[string]*proxy.WSSession)}

// maxWSRepeaterSessions bounds how many connections can be open at once.
const maxWSRepeaterSessions = 16

// WSRepeaterOpen connects to a WebSocket endpoint and returns the session id.
// headers are added to the upgrade request (Origin, Cookie, Authorization,
// Sec-WebSocket-Protocol and so on).
func (a *App) WSRepeaterOpen(url string, headers map[string]string) (string, error) {
	url = strings.TrimSpace(url)
	lower := strings.ToLower(url)
	if !strings.HasPrefix(lower, "ws://") && !strings.HasPrefix(lower, "wss://") &&
		!strings.HasPrefix(lower, "http://") && !strings.HasPrefix(lower, "https://") {
		return "", fmt.Errorf("the URL must start with ws:// or wss://")
	}
	clean := make(map[string]string, len(headers))
	for k, v := range headers {
		k = strings.TrimSpace(k)
		if k == "" || strings.ContainsAny(k, "\r\n:") || strings.ContainsAny(v, "\r\n") {
			return "", fmt.Errorf("invalid header %q", k)
		}
		switch strings.ToLower(k) {
		case "host", "upgrade", "connection", "sec-websocket-key", "sec-websocket-version":
			// Set by the handshake itself; sending them twice breaks it.
			continue
		}
		clean[k] = v
	}

	wsRepeater.Lock()
	if len(wsRepeater.sessions) >= maxWSRepeaterSessions {
		wsRepeater.Unlock()
		return "", fmt.Errorf("%d WebSocket sessions are already open; close one first", maxWSRepeaterSessions)
	}
	wsRepeater.next++
	id := fmt.Sprintf("ws-%d-%d", time.Now().UnixMilli(), wsRepeater.next)
	wsRepeater.Unlock()

	ended := false // guarded by wsRepeater's lock
	session, err := proxy.OpenWSSession(a.ctx, id, url, clean,
		func(f proxy.WSSessionFrame) {
			runtime.EventsEmit(a.ctx, "wsrepeater:frame", f)
		},
		func(reason string) {
			wsRepeater.Lock()
			ended = true
			delete(wsRepeater.sessions, id)
			wsRepeater.Unlock()
			runtime.EventsEmit(a.ctx, "wsrepeater:closed", map[string]string{"session_id": id, "reason": reason})
		})
	if err != nil {
		return "", err
	}
	wsRepeater.Lock()
	if !ended {
		wsRepeater.sessions[id] = session
	}
	wsRepeater.Unlock()
	return id, nil
}

// WSRepeaterSend writes one frame. opcode is 1 (text), 2 (binary), 8 (close),
// 9 (ping) or 10 (pong). When isBase64 is set the payload is decoded first,
// which is how binary frames are sent.
func (a *App) WSRepeaterSend(sessionID string, opcode int, payload string, isBase64 bool) error {
	switch opcode {
	case 0x1, 0x2, 0x8, 0x9, 0xA:
	default:
		return fmt.Errorf("unsupported opcode %d", opcode)
	}
	data := []byte(payload)
	if isBase64 {
		decoded, err := base64.StdEncoding.DecodeString(strings.TrimSpace(payload))
		if err != nil {
			return fmt.Errorf("payload is not valid base64: %w", err)
		}
		data = decoded
	}
	wsRepeater.Lock()
	session := wsRepeater.sessions[sessionID]
	wsRepeater.Unlock()
	if session == nil {
		return proxy.ErrWSSessionClosed
	}
	return session.Send(byte(opcode), data)
}

// WSRepeaterClose ends a session. Closing one that has already ended is not an error.
func (a *App) WSRepeaterClose(sessionID string) {
	wsRepeater.Lock()
	session := wsRepeater.sessions[sessionID]
	wsRepeater.Unlock()
	if session != nil {
		session.Close()
	}
}

// ── WebSocket interception ──

// wsHoldTimeout is how long a held frame waits for a decision before it is
// forwarded unchanged, so a forgotten frame cannot stall a connection forever.
const wsHoldTimeout = 5 * time.Minute

var wsHeld = struct {
	sync.Mutex
	pending map[string]chan proxy.WSInterceptDecision
}{pending: make(map[string]chan proxy.WSInterceptDecision)}

// wsHoldFrame is the proxy's intercept handler: it announces the frame and
// blocks the relay until the user decides.
func (a *App) wsHoldFrame(frame *proxy.WSFrame) proxy.WSInterceptDecision {
	forward := proxy.WSInterceptDecision{Action: proxy.WSForward}
	if a.ctx == nil {
		return forward
	}
	ch := make(chan proxy.WSInterceptDecision, 1)
	wsHeld.Lock()
	wsHeld.pending[frame.ID] = ch
	wsHeld.Unlock()
	defer func() {
		wsHeld.Lock()
		delete(wsHeld.pending, frame.ID)
		wsHeld.Unlock()
	}()

	runtime.EventsEmit(a.ctx, "ws:intercepted", frame)
	timer := time.NewTimer(wsHoldTimeout)
	defer timer.Stop()
	select {
	case d := <-ch:
		return d
	case <-timer.C:
		runtime.EventsEmit(a.ctx, "ws:released", frame.ID)
		return forward
	case <-a.ctx.Done():
		return forward
	}
}

// wsReleaseAll forwards every held frame unchanged.
func wsReleaseAll() {
	wsHeld.Lock()
	defer wsHeld.Unlock()
	for _, ch := range wsHeld.pending {
		select {
		case ch <- proxy.WSInterceptDecision{Action: proxy.WSForward}:
		default:
		}
	}
}

// WSInterceptDecide answers a held frame. action is "forward" or "drop". When
// modified is set, payload replaces the frame's payload (base64 when isBase64
// is set, which is how binary frames are edited).
func (a *App) WSInterceptDecide(frameID, action, payload string, isBase64, modified bool) error {
	decision := proxy.WSInterceptDecision{Action: proxy.WSForward}
	switch action {
	case "forward":
		if modified {
			data := []byte(payload)
			if isBase64 {
				decoded, err := base64.StdEncoding.DecodeString(strings.TrimSpace(payload))
				if err != nil {
					return fmt.Errorf("payload is not valid base64: %w", err)
				}
				data = decoded
			}
			if data == nil {
				data = []byte{}
			}
			decision.ModifiedPayload = data
		}
	case "drop":
		decision.Action = proxy.WSDrop
	default:
		return fmt.Errorf("unknown action %q", action)
	}
	wsHeld.Lock()
	ch := wsHeld.pending[frameID]
	wsHeld.Unlock()
	if ch == nil {
		return fmt.Errorf("that frame is no longer held")
	}
	select {
	case ch <- decision:
	default:
	}
	return nil
}
