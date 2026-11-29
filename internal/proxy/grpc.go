package proxy

import (
	"encoding/binary"
	"fmt"
	"math"
	"net/http"
	"strings"
)

// GRPCMessage represents a single gRPC length-prefixed message frame.
type GRPCMessage struct {
	Compressed bool         `json:"compressed"`
	Length     uint32       `json:"length"`
	Data       []byte       `json:"data"`
	Fields     []ProtoField `json:"fields"`
}

// ProtoField is a single protobuf field decoded without a .proto schema.
// WireType values: 0=varint, 1=64-bit fixed, 2=length-delimited, 5=32-bit fixed.
type ProtoField struct {
	Number   int         `json:"number"`
	WireType int         `json:"wire_type"`
	Value    interface{} `json:"value"`
}

// isGRPCResponse returns true when the response Content-Type indicates gRPC.
func isGRPCResponse(headers http.Header) bool {
	ct := headers.Get("Content-Type")
	return strings.HasPrefix(strings.ToLower(ct), "application/grpc")
}

// decodeGRPCFrame parses one gRPC length-prefixed message frame from data.
// Frame format: [1-byte compressed flag] [4-byte big-endian length] [payload].
func decodeGRPCFrame(data []byte) (*GRPCMessage, error) {
	if len(data) < 5 {
		return nil, fmt.Errorf("grpc frame too short: need 5 bytes, got %d", len(data))
	}

	msg := &GRPCMessage{
		Compressed: data[0] == 1,
		Length:     binary.BigEndian.Uint32(data[1:5]),
	}

	payloadEnd := 5 + int(msg.Length)
	if payloadEnd > len(data) {
		return nil, fmt.Errorf("grpc frame truncated: declared %d bytes, have %d", msg.Length, len(data)-5)
	}
	msg.Data = data[5:payloadEnd]

	if !msg.Compressed {
		fields, err := decodeProtobuf(msg.Data)
		if err == nil {
			msg.Fields = fields
		}
	}

	return msg, nil
}

// decodeProtobuf parses raw protobuf wire-format bytes into fields without a
// .proto schema. It decodes what it can: varints, fixed-width integers/floats,
// and length-delimited blobs (returned as strings; nested messages are not
// recursively decoded to avoid ambiguity).
func decodeProtobuf(data []byte) ([]ProtoField, error) {
	var fields []ProtoField
	pos := 0

	for pos < len(data) {
		// Each field starts with a varint tag = (field_number << 3) | wire_type.
		tag, n, err := decodeVarint(data[pos:])
		if err != nil {
			return fields, fmt.Errorf("decode tag at offset %d: %w", pos, err)
		}
		pos += n

		wireType := int(tag & 0x07)
		fieldNumber := int(tag >> 3)
		if fieldNumber == 0 {
			return fields, fmt.Errorf("invalid field number 0 at offset %d", pos-n)
		}

		field := ProtoField{Number: fieldNumber, WireType: wireType}

		switch wireType {
		case 0: // varint
			v, vn, err := decodeVarint(data[pos:])
			if err != nil {
				return fields, fmt.Errorf("decode varint field %d: %w", fieldNumber, err)
			}
			pos += vn
			field.Value = v

		case 1: // 64-bit fixed
			if pos+8 > len(data) {
				return fields, fmt.Errorf("truncated 64-bit field %d", fieldNumber)
			}
			bits := binary.LittleEndian.Uint64(data[pos : pos+8])
			field.Value = math.Float64frombits(bits)
			pos += 8

		case 2: // length-delimited (string, bytes, or embedded message)
			length, ln, err := decodeVarint(data[pos:])
			if err != nil {
				return fields, fmt.Errorf("decode length for field %d: %w", fieldNumber, err)
			}
			pos += ln
			end := pos + int(length)
			if end > len(data) {
				return fields, fmt.Errorf("truncated length-delimited field %d", fieldNumber)
			}
			field.Value = string(data[pos:end])
			pos = end

		case 5: // 32-bit fixed
			if pos+4 > len(data) {
				return fields, fmt.Errorf("truncated 32-bit field %d", fieldNumber)
			}
			bits := binary.LittleEndian.Uint32(data[pos : pos+4])
			field.Value = math.Float32frombits(bits)
			pos += 4

		default:
			return fields, fmt.Errorf("unsupported wire type %d for field %d", wireType, fieldNumber)
		}

		fields = append(fields, field)
	}

	return fields, nil
}

// decodeVarint reads a base-128 varint from buf and returns the value and the
// number of bytes consumed.
func decodeVarint(buf []byte) (uint64, int, error) {
	var val uint64
	for i := 0; i < len(buf) && i < 10; i++ {
		b := buf[i]
		val |= uint64(b&0x7F) << (7 * i)
		if b < 0x80 {
			return val, i + 1, nil
		}
	}
	return 0, 0, fmt.Errorf("varint overflow or truncated")
}

// annotateGRPCEntry enriches a RequestEntry with decoded gRPC/protobuf field
// metadata when the response Content-Type is application/grpc. Mirrors the
// SSE annotation pattern (annotateSSEEntry in sse.go).
func annotateGRPCEntry(entry *RequestEntry) {
	if entry == nil || len(entry.ResponseBody) == 0 {
		return
	}
	if entry.ResponseHeaders == nil {
		return
	}
	if !isGRPCResponse(http.Header(entry.ResponseHeaders)) {
		return
	}

	msg, err := decodeGRPCFrame(entry.ResponseBody)
	if err != nil {
		return
	}

	if entry.ResponseHeaders == nil {
		entry.ResponseHeaders = make(map[string][]string)
	}
	entry.ResponseHeaders["X-Pry-GRPC-Fields"] = []string{fmt.Sprintf("%d", len(msg.Fields))}

	if len(msg.Fields) == 0 {
		return
	}

	var sb strings.Builder
	sb.WriteString("[gRPC] ")
	for i, f := range msg.Fields {
		if i > 0 {
			sb.WriteString(", ")
		}
		wt := "unknown"
		switch f.WireType {
		case 0:
			wt = "varint"
		case 1:
			wt = "fixed64"
		case 2:
			wt = "bytes"
		case 5:
			wt = "fixed32"
		}
		fmt.Fprintf(&sb, "field%d(%s)", f.Number, wt)
		// Stop after 10 fields to keep the summary compact.
		if i >= 9 {
			fmt.Fprintf(&sb, " ... +%d more", len(msg.Fields)-10)
			break
		}
	}

	if entry.Comment != "" {
		entry.Comment = entry.Comment + " | " + sb.String()
	} else {
		entry.Comment = sb.String()
	}
}
