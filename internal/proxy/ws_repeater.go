package proxy

import (
	"context"
	"errors"
	"fmt"
	"net"
	"sync"
	"sync/atomic"
	"time"
)

// WSSessionFrame is one frame sent or received on a repeater session.
type WSSessionFrame struct {
	SessionID string    `json:"session_id"`
	Direction string    `json:"direction"` // "sent" or "received"
	Opcode    byte      `json:"opcode"`
	OpcodeStr string    `json:"opcode_str"`
	Payload   []byte    `json:"payload"`
	Timestamp time.Time `json:"timestamp"`
}

// WSSession is a WebSocket connection opened by the user (not relayed from a
// browser) so that frames can be written, edited and re-sent by hand. Frames in
// both directions are reported through onFrame; onClose fires exactly once.
type WSSession struct {
	id      string
	conn    net.Conn
	writeMu sync.Mutex
	sendMu  sync.Mutex
	closed  atomic.Bool
	once    sync.Once
	onFrame func(WSSessionFrame)
	onClose func(reason string)
}

// ErrWSSessionClosed is returned by Send after the session has ended.
var ErrWSSessionClosed = errors.New("websocket session is closed")

// OpenWSSession performs the upgrade handshake against targetURL (ws://,
// wss://, http:// or https://) with the given extra headers and starts
// reading frames. Pings are answered automatically.
func OpenWSSession(ctx context.Context, id, targetURL string, headers map[string]string,
	onFrame func(WSSessionFrame), onClose func(reason string)) (*WSSession, error) {
	conn, err := wsHandshake(ctx, targetURL, headers)
	if err != nil {
		return nil, err
	}
	s := &WSSession{id: id, conn: conn, onFrame: onFrame, onClose: onClose}
	go s.readLoop()
	return s, nil
}

// ID returns the identifier the session was opened with.
func (s *WSSession) ID() string { return s.id }

func (s *WSSession) emit(direction string, opcode byte, payload []byte) {
	if s.onFrame == nil {
		return
	}
	s.onFrame(WSSessionFrame{
		SessionID: s.id,
		Direction: direction,
		Opcode:    opcode,
		OpcodeStr: opcodeString(opcode),
		Payload:   payload,
		Timestamp: time.Now(),
	})
}

func (s *WSSession) finish(reason string) {
	s.once.Do(func() {
		s.closed.Store(true)
		s.conn.Close()
		if s.onClose != nil {
			s.onClose(reason)
		}
	})
}

func (s *WSSession) write(opcode byte, payload []byte) error {
	s.writeMu.Lock()
	defer s.writeMu.Unlock()
	s.conn.SetWriteDeadline(time.Now().Add(30 * time.Second))
	_, err := s.conn.Write(buildWebSocketFrame(opcode, payload, true))
	return err
}

// Send writes one masked frame. Control frames (close, ping, pong) may carry
// at most 125 bytes.
func (s *WSSession) Send(opcode byte, payload []byte) error {
	if opcode > 0xF {
		return fmt.Errorf("invalid opcode %d", opcode)
	}
	if opcode >= 0x8 && len(payload) > 125 {
		return fmt.Errorf("%s frames carry at most 125 bytes (got %d)", opcodeString(opcode), len(payload))
	}
	return s.send(opcode, payload)
}

// send reports the frame and then writes it, under one lock, so that the
// frame always appears before the server's answer to it.
func (s *WSSession) send(opcode byte, payload []byte) error {
	s.sendMu.Lock()
	defer s.sendMu.Unlock()
	if s.closed.Load() {
		return ErrWSSessionClosed
	}
	s.emit("sent", opcode, payload)
	if err := s.write(opcode, payload); err != nil {
		s.finish("write failed: " + err.Error())
		return ErrWSSessionClosed
	}
	return nil
}

// Close ends the session: a close frame is sent (best effort) and the
// connection is dropped.
func (s *WSSession) Close() {
	_ = s.write(0x8, []byte{0x03, 0xE8}) // 1000 normal closure
	s.finish("closed")
}

func (s *WSSession) readLoop() {
	for {
		opcode, payload, _, err := readWebSocketFrame(s.conn)
		if err != nil {
			s.finish("connection ended: " + err.Error())
			return
		}
		s.emit("received", opcode, payload)
		switch opcode {
		case 0x9: // ping → pong with the same payload
			if s.send(0xA, payload) != nil {
				return
			}
		case 0x8:
			reason := "closed by server"
			if len(payload) >= 2 {
				reason = fmt.Sprintf("closed by server (code %d)", int(payload[0])<<8|int(payload[1]))
			}
			_ = s.write(0x8, payload)
			s.finish(reason)
			return
		}
	}
}
