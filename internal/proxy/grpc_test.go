package proxy

import (
	"encoding/binary"
	"math"
	"net/http"
	"testing"
)

func TestIsGRPCResponse(t *testing.T) {
	tests := []struct {
		ct   string
		want bool
	}{
		{"application/grpc", true},
		{"application/grpc+proto", true},
		{"Application/GRPC", true},
		{"text/html", false},
		{"application/json", false},
		{"", false},
	}
	for _, tt := range tests {
		h := http.Header{}
		h.Set("Content-Type", tt.ct)
		got := isGRPCResponse(h)
		if got != tt.want {
			t.Errorf("isGRPCResponse(%q) = %v, want %v", tt.ct, got, tt.want)
		}
	}
}

func TestDecodeVarint(t *testing.T) {
	// 300 encoded as varint: 0xAC 0x02
	buf := []byte{0xAC, 0x02}
	val, n, err := decodeVarint(buf)
	if err != nil {
		t.Fatalf("decodeVarint: %v", err)
	}
	if val != 300 || n != 2 {
		t.Errorf("decodeVarint = (%d, %d), want (300, 2)", val, n)
	}

	// Single byte varint: 1
	val2, n2, err := decodeVarint([]byte{0x01})
	if err != nil {
		t.Fatalf("decodeVarint: %v", err)
	}
	if val2 != 1 || n2 != 1 {
		t.Errorf("decodeVarint = (%d, %d), want (1, 1)", val2, n2)
	}
}

func TestDecodeVarintOverflow(t *testing.T) {
	buf := make([]byte, 10)
	for i := range buf {
		buf[i] = 0x80
	}
	_, _, err := decodeVarint(buf)
	if err == nil {
		t.Error("expected error for varint overflow")
	}
}

func TestDecodeProtobuf(t *testing.T) {
	// field 1 (varint) = 150, field 2 (length-delimited) = "hello"
	var buf []byte
	buf = append(buf, 0x08, 0x96, 0x01)  // field 1: tag=0x08, varint=150
	buf = append(buf, 0x12, 0x05)         // field 2: tag=0x12, length=5
	buf = append(buf, []byte("hello")...)

	fields, err := decodeProtobuf(buf)
	if err != nil {
		t.Fatalf("decodeProtobuf: %v", err)
	}
	if len(fields) != 2 {
		t.Fatalf("expected 2 fields, got %d", len(fields))
	}
	if fields[0].Number != 1 || fields[0].WireType != 0 {
		t.Errorf("field 0: number=%d wire=%d, want 1/0", fields[0].Number, fields[0].WireType)
	}
	if v, ok := fields[0].Value.(uint64); !ok || v != 150 {
		t.Errorf("field 0 value = %v, want 150", fields[0].Value)
	}
	if fields[1].Number != 2 || fields[1].WireType != 2 {
		t.Errorf("field 1: number=%d wire=%d, want 2/2", fields[1].Number, fields[1].WireType)
	}
	if v, ok := fields[1].Value.(string); !ok || v != "hello" {
		t.Errorf("field 1 value = %q, want \"hello\"", fields[1].Value)
	}
}

func TestDecodeProtobufFixed(t *testing.T) {
	var buf []byte
	// Field 3 (wire type 1, 64-bit) = float64(3.14)
	buf = append(buf, (3<<3)|1)
	var f64buf [8]byte
	binary.LittleEndian.PutUint64(f64buf[:], math.Float64bits(3.14))
	buf = append(buf, f64buf[:]...)
	// Field 4 (wire type 5, 32-bit) = float32(2.5)
	buf = append(buf, (4<<3)|5)
	var f32buf [4]byte
	binary.LittleEndian.PutUint32(f32buf[:], math.Float32bits(2.5))
	buf = append(buf, f32buf[:]...)

	fields, err := decodeProtobuf(buf)
	if err != nil {
		t.Fatalf("decodeProtobuf: %v", err)
	}
	if len(fields) != 2 {
		t.Fatalf("expected 2 fields, got %d", len(fields))
	}
	f64val, ok := fields[0].Value.(float64)
	if !ok || math.Abs(f64val-3.14) > 0.001 {
		t.Errorf("field 0 value = %v, want ~3.14", fields[0].Value)
	}
	f32val, ok := fields[1].Value.(float32)
	if !ok || math.Abs(float64(f32val)-2.5) > 0.001 {
		t.Errorf("field 1 value = %v, want ~2.5", fields[1].Value)
	}
}

func TestDecodeGRPCFrame(t *testing.T) {
	payload := []byte{0x08, 0x96, 0x01} // field 1 varint 150
	frame := make([]byte, 5+len(payload))
	frame[0] = 0 // not compressed
	binary.BigEndian.PutUint32(frame[1:5], uint32(len(payload)))
	copy(frame[5:], payload)

	msg, err := decodeGRPCFrame(frame)
	if err != nil {
		t.Fatalf("decodeGRPCFrame: %v", err)
	}
	if msg.Compressed {
		t.Error("expected not compressed")
	}
	if msg.Length != uint32(len(payload)) {
		t.Errorf("length = %d, want %d", msg.Length, len(payload))
	}
	if len(msg.Fields) != 1 {
		t.Fatalf("expected 1 field, got %d", len(msg.Fields))
	}
}

func TestDecodeGRPCFrameTooShort(t *testing.T) {
	_, err := decodeGRPCFrame([]byte{0x00, 0x01})
	if err == nil {
		t.Error("expected error for short frame")
	}
}

func TestDecodeGRPCFrameTruncated(t *testing.T) {
	frame := []byte{0x00, 0x00, 0x00, 0x00, 0x10} // declares 16 bytes but has 0
	_, err := decodeGRPCFrame(frame)
	if err == nil {
		t.Error("expected error for truncated frame")
	}
}

func TestAnnotateGRPCEntry_NonGRPC(t *testing.T) {
	entry := &RequestEntry{
		ResponseHeaders: map[string][]string{"Content-Type": {"text/html"}},
		ResponseBody:    []byte("hello"),
	}
	annotateGRPCEntry(entry)
	if entry.Comment != "" {
		t.Errorf("non-gRPC entry should have empty comment, got %q", entry.Comment)
	}
}

func TestAnnotateGRPCEntry_Valid(t *testing.T) {
	payload := []byte{0x08, 0x96, 0x01}
	frame := make([]byte, 5+len(payload))
	frame[0] = 0
	binary.BigEndian.PutUint32(frame[1:5], uint32(len(payload)))
	copy(frame[5:], payload)

	entry := &RequestEntry{
		ResponseHeaders: map[string][]string{"Content-Type": {"application/grpc"}},
		ResponseBody:    frame,
	}
	annotateGRPCEntry(entry)
	if entry.Comment == "" {
		t.Error("gRPC entry should have comment annotation")
	}
	if _, ok := entry.ResponseHeaders["X-Pry-GRPC-Fields"]; !ok {
		t.Error("expected X-Pry-GRPC-Fields header")
	}
}

func TestAnnotateGRPCEntry_Nil(t *testing.T) {
	annotateGRPCEntry(nil) // should not panic
}

func TestAnnotateGRPCEntry_EmptyBody(t *testing.T) {
	entry := &RequestEntry{
		ResponseHeaders: map[string][]string{"Content-Type": {"application/grpc"}},
	}
	annotateGRPCEntry(entry)
	if entry.Comment != "" {
		t.Errorf("empty body gRPC entry should have empty comment, got %q", entry.Comment)
	}
}

func TestDecodeProtobufEmpty(t *testing.T) {
	fields, err := decodeProtobuf(nil)
	if err != nil {
		t.Fatalf("decodeProtobuf(nil): %v", err)
	}
	if len(fields) != 0 {
		t.Errorf("expected 0 fields, got %d", len(fields))
	}
}
