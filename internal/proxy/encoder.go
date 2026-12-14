package proxy

import (
	"bytes"
	"compress/flate"
	"compress/gzip"
	"crypto/hmac"
	"crypto/md5"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"html"
	"io"
	"net/url"
	"strconv"
	"strings"

	"github.com/loudmumble/pry/internal/config"
)

// Encode encodes input with the specified encoding type.
func Encode(input, encoding string) (string, error) {
	switch encoding {
	case "base64":
		return base64.StdEncoding.EncodeToString([]byte(input)), nil
	case "base64url":
		return base64.URLEncoding.EncodeToString([]byte(input)), nil
	case "url":
		return url.QueryEscape(input), nil
	case "url_all":
		var buf strings.Builder
		for _, b := range []byte(input) {
			fmt.Fprintf(&buf, "%%%02X", b)
		}
		return buf.String(), nil
	case "html":
		return html.EscapeString(input), nil
	case "html_decimal":
		var buf strings.Builder
		for _, r := range input {
			fmt.Fprintf(&buf, "&#%d;", r)
		}
		return buf.String(), nil
	case "html_hex":
		var buf strings.Builder
		for _, r := range input {
			fmt.Fprintf(&buf, "&#x%x;", r)
		}
		return buf.String(), nil
	case "hex":
		return hex.EncodeToString([]byte(input)), nil
	case "ascii_hex":
		var buf strings.Builder
		for _, b := range []byte(input) {
			fmt.Fprintf(&buf, "\\x%02x", b)
		}
		return buf.String(), nil
	case "unicode":
		var buf strings.Builder
		for _, r := range input {
			fmt.Fprintf(&buf, "\\u%04x", r)
		}
		return buf.String(), nil
	case "octal":
		var buf strings.Builder
		for _, b := range []byte(input) {
			fmt.Fprintf(&buf, "\\%03o", b)
		}
		return buf.String(), nil
	case "binary":
		var parts []string
		for _, b := range []byte(input) {
			parts = append(parts, fmt.Sprintf("%08b", b))
		}
		return strings.Join(parts, " "), nil
	case "decimal":
		var parts []string
		for _, b := range []byte(input) {
			parts = append(parts, strconv.Itoa(int(b)))
		}
		return strings.Join(parts, " "), nil
	case "morse":
		return toMorse(input)
	case "gzip":
		var buf bytes.Buffer
		w := gzip.NewWriter(&buf)
		if _, err := w.Write([]byte(input)); err != nil {
			return "", err
		}
		w.Close()
		return base64.StdEncoding.EncodeToString(buf.Bytes()), nil
	case "deflate":
		var buf bytes.Buffer
		w, err := flate.NewWriter(&buf, flate.DefaultCompression)
		if err != nil {
			return "", err
		}
		if _, err := w.Write([]byte(input)); err != nil {
			return "", err
		}
		w.Close()
		return base64.StdEncoding.EncodeToString(buf.Bytes()), nil
	default:
		return "", fmt.Errorf("unsupported encoding: %s", encoding)
	}
}

// Decode decodes input with the specified encoding type.
func Decode(input, encoding string) (string, error) {
	switch encoding {
	case "base64":
		b, err := base64.StdEncoding.DecodeString(input)
		if err != nil {
			return "", err
		}
		return string(b), nil
	case "base64url":
		b, err := base64.URLEncoding.DecodeString(input)
		if err != nil {
			return "", err
		}
		return string(b), nil
	case "url", "url_all":
		return url.QueryUnescape(input)
	case "html", "html_decimal", "html_hex":
		return html.UnescapeString(input), nil
	case "hex":
		clean := strings.ReplaceAll(input, " ", "")
		b, err := hex.DecodeString(clean)
		if err != nil {
			return "", err
		}
		return string(b), nil
	case "ascii_hex":
		clean := strings.ReplaceAll(input, "\\x", "")
		b, err := hex.DecodeString(clean)
		if err != nil {
			return "", err
		}
		return string(b), nil
	case "unicode":
		result := input
		for strings.Contains(result, "\\u") {
			idx := strings.Index(result, "\\u")
			if idx+6 > len(result) {
				break
			}
			hexStr := result[idx+2 : idx+6]
			codePoint, err := strconv.ParseInt(hexStr, 16, 32)
			if err != nil {
				break
			}
			result = result[:idx] + string(rune(codePoint)) + result[idx+6:]
		}
		return result, nil
	case "octal":
		var resultBytes []byte
		parts := strings.Split(input, "\\")
		for _, part := range parts {
			if part == "" {
				continue
			}
			val, err := strconv.ParseUint(part, 8, 8)
			if err != nil {
				continue
			}
			resultBytes = append(resultBytes, byte(val))
		}
		return string(resultBytes), nil
	case "binary":
		parts := strings.Fields(input)
		var resultBytes []byte
		for _, p := range parts {
			val, err := strconv.ParseUint(p, 2, 8)
			if err != nil {
				continue
			}
			resultBytes = append(resultBytes, byte(val))
		}
		return string(resultBytes), nil
	case "decimal":
		parts := strings.Fields(input)
		var resultBytes []byte
		for _, p := range parts {
			val, err := strconv.ParseUint(p, 10, 8)
			if err != nil {
				continue
			}
			resultBytes = append(resultBytes, byte(val))
		}
		return string(resultBytes), nil
	case "morse":
		return fromMorse(input)
	case "gzip":
		decoded, err := base64.StdEncoding.DecodeString(input)
		if err != nil {
			return "", err
		}
		r, err := gzip.NewReader(bytes.NewReader(decoded))
		if err != nil {
			return "", err
		}
		defer r.Close()
		b, err := io.ReadAll(io.LimitReader(r, config.MaxBodyCaptureSize))
		if err != nil {
			return "", err
		}
		return string(b), nil
	case "deflate":
		decoded, err := base64.StdEncoding.DecodeString(input)
		if err != nil {
			return "", err
		}
		r := flate.NewReader(bytes.NewReader(decoded))
		defer r.Close()
		b, err := io.ReadAll(io.LimitReader(r, config.MaxBodyCaptureSize))
		if err != nil {
			return "", err
		}
		return string(b), nil
	default:
		return "", fmt.Errorf("unsupported encoding: %s", encoding)
	}
}

// SupportedEncodings returns the list of supported encoding names.
func SupportedEncodings() []string {
	return []string{
		"base64", "base64url", "url", "url_all",
		"html", "html_decimal", "html_hex",
		"hex", "ascii_hex", "unicode", "octal", "binary", "decimal",
		"gzip", "deflate", "morse",
	}
}

// morseTable maps uppercase characters to International Morse Code.
var morseTable = map[rune]string{
	'A': ".-", 'B': "-...", 'C': "-.-.", 'D': "-..", 'E': ".", 'F': "..-.",
	'G': "--.", 'H': "....", 'I': "..", 'J': ".---", 'K': "-.-", 'L': ".-..",
	'M': "--", 'N': "-.", 'O': "---", 'P': ".--.", 'Q': "--.-", 'R': ".-.",
	'S': "...", 'T': "-", 'U': "..-", 'V': "...-", 'W': ".--", 'X': "-..-",
	'Y': "-.--", 'Z': "--..",
	'0': "-----", '1': ".----", '2': "..---", '3': "...--", '4': "....-",
	'5': ".....", '6': "-....", '7': "--...", '8': "---..", '9': "----.",
	'.': ".-.-.-", ',': "--..--", '?': "..--..", '\'': ".----.", '!': "-.-.--",
	'/': "-..-.", '(': "-.--.", ')': "-.--.-", '&': ".-...", ':': "---...",
	';': "-.-.-.", '=': "-...-", '+': ".-.-.", '-': "-....-", '_': "..--.-",
	'"': ".-..-.", '$': "...-..-", '@': ".--.-.",
}

// reverseMorseTable is derived from morseTable for decoding.
var reverseMorseTable = func() map[string]rune {
	m := make(map[string]rune, len(morseTable))
	for r, code := range morseTable {
		m[code] = r
	}
	return m
}()

// toMorse converts text to International Morse Code. Letters within a word are
// separated by a single space and words by " / ". Morse is case-insensitive, so
// output maps to the uppercase form. A character with no Morse code is an
// error rather than being dropped from the output.
func toMorse(input string) (string, error) {
	var words []string
	for _, word := range strings.Fields(strings.ToUpper(input)) {
		var letters []string
		for _, r := range word {
			code, ok := morseTable[r]
			if !ok {
				return "", fmt.Errorf("morse has no code for %q", r)
			}
			letters = append(letters, code)
		}
		words = append(words, strings.Join(letters, " "))
	}
	return strings.Join(words, " / "), nil
}

// fromMorse converts International Morse Code back to text. Words are delimited by
// "/" and letters by whitespace. An unknown symbol is an error.
func fromMorse(input string) (string, error) {
	var buf strings.Builder
	words := strings.Split(input, "/")
	for wi, word := range words {
		if wi > 0 {
			buf.WriteByte(' ')
		}
		for _, code := range strings.Fields(word) {
			r, ok := reverseMorseTable[code]
			if !ok {
				return "", fmt.Errorf("unknown morse symbol %q", code)
			}
			buf.WriteRune(r)
		}
	}
	return buf.String(), nil
}

// Hash computes a hash of the input using the given algorithm.
func Hash(input, algorithm string) (string, error) {
	data := []byte(input)
	switch algorithm {
	case "md5":
		h := md5.Sum(data)
		return hex.EncodeToString(h[:]), nil
	case "sha1":
		h := sha1.Sum(data)
		return hex.EncodeToString(h[:]), nil
	case "sha256":
		h := sha256.Sum256(data)
		return hex.EncodeToString(h[:]), nil
	case "sha384":
		h := sha512.Sum384(data)
		return hex.EncodeToString(h[:]), nil
	case "sha512":
		h := sha512.Sum512(data)
		return hex.EncodeToString(h[:]), nil
	default:
		return "", fmt.Errorf("unsupported algorithm: %s", algorithm)
	}
}

// HashAll computes all supported hashes for the input.
func HashAll(input string) map[string]string {
	result := make(map[string]string)
	for _, algo := range []string{"md5", "sha1", "sha256", "sha384", "sha512"} {
		h, err := Hash(input, algo)
		if err == nil {
			result[algo] = h
		}
	}
	return result
}

// SupportedHashAlgorithms returns supported hash algorithm names.
func SupportedHashAlgorithms() []string {
	return []string{"md5", "sha1", "sha256", "sha384", "sha512"}
}

// HMAC computes an HMAC of the input using the given key and algorithm.
func HMAC(input, key, algorithm string) (string, error) {
	keyBytes := []byte(key)
	data := []byte(input)
	switch algorithm {
	case "hmac-sha1":
		mac := hmac.New(sha1.New, keyBytes)
		mac.Write(data)
		return hex.EncodeToString(mac.Sum(nil)), nil
	case "hmac-sha256":
		mac := hmac.New(sha256.New, keyBytes)
		mac.Write(data)
		return hex.EncodeToString(mac.Sum(nil)), nil
	case "hmac-sha512":
		mac := hmac.New(sha512.New, keyBytes)
		mac.Write(data)
		return hex.EncodeToString(mac.Sum(nil)), nil
	default:
		return "", fmt.Errorf("unsupported HMAC algorithm: %s", algorithm)
	}
}

// SupportedHMACAlgorithms returns supported HMAC algorithm names.
func SupportedHMACAlgorithms() []string {
	return []string{"hmac-sha1", "hmac-sha256", "hmac-sha512"}
}

// JWTDecode decodes a JWT token into its header and payload components.
func JWTDecode(token string) (map[string]interface{}, error) {
	parts := strings.Split(token, ".")
	if len(parts) < 2 {
		return nil, fmt.Errorf("not a valid JWT: expected at least 2 dot-separated parts")
	}

	result := make(map[string]interface{})
	for i, name := range []string{"header", "payload"} {
		if i >= len(parts) {
			break
		}
		padded := parts[i]
		if m := len(padded) % 4; m != 0 {
			padded += strings.Repeat("=", 4-m)
		}
		decoded, err := base64.URLEncoding.DecodeString(padded)
		if err != nil {
			result[name] = fmt.Sprintf("decode error: %v", err)
			continue
		}
		var parsed interface{}
		if err := json.Unmarshal(decoded, &parsed); err != nil {
			result[name] = string(decoded)
		} else {
			result[name] = parsed
		}
	}

	if len(parts) >= 3 {
		result["signature"] = parts[2]
	}

	return result, nil
}

// JWTDecodeString returns a pretty-printed JSON string of decoded JWT.
func JWTDecodeString(token string) (string, error) {
	decoded, err := JWTDecode(token)
	if err != nil {
		return "", err
	}
	out, err := json.MarshalIndent(decoded, "", "  ")
	if err != nil {
		return "", err
	}
	return string(out), nil
}

// SmartDecodeStep records one auto-detection step.
type SmartDecodeStep struct {
	Encoding string `json:"encoding"`
	Input    string `json:"input"`
	Output   string `json:"output"`
}

// SmartDecode attempts to auto-detect and recursively decode input.
func SmartDecode(input string) (string, []SmartDecodeStep) {
	steps := []SmartDecodeStep{} // empty, not nil: JSON shows [] when nothing decodes
	current := input
	maxDepth := 10

	for i := 0; i < maxDepth; i++ {
		trimmed := strings.TrimSpace(current)

		// Try base64
		if len(trimmed) >= 4 && isBase64(trimmed) {
			decoded, err := base64.StdEncoding.DecodeString(trimmed)
			if err == nil && isPrintable(decoded) && len(decoded) > 0 {
				steps = append(steps, SmartDecodeStep{Encoding: "base64", Input: current, Output: string(decoded)})
				current = string(decoded)
				continue
			}
		}

		// Try URL encoding
		if strings.Contains(trimmed, "%") {
			decoded, err := url.QueryUnescape(trimmed)
			if err == nil && decoded != trimmed {
				steps = append(steps, SmartDecodeStep{Encoding: "url", Input: current, Output: decoded})
				current = decoded
				continue
			}
		}

		// Try HTML entities
		if strings.Contains(trimmed, "&#") {
			decoded := html.UnescapeString(trimmed)
			if decoded != trimmed {
				steps = append(steps, SmartDecodeStep{Encoding: "html_entities", Input: current, Output: decoded})
				current = decoded
				continue
			}
		}

		// Try hex
		if len(trimmed) >= 4 && len(trimmed)%2 == 0 && isHex(trimmed) {
			decoded, err := hex.DecodeString(trimmed)
			if err == nil && isPrintable(decoded) {
				steps = append(steps, SmartDecodeStep{Encoding: "hex", Input: current, Output: string(decoded)})
				current = string(decoded)
				continue
			}
		}

		break
	}

	return current, steps
}

func isBase64(s string) bool {
	for _, c := range s {
		if !((c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '+' || c == '/' || c == '=') {
			return false
		}
	}
	return true
}

func isHex(s string) bool {
	for _, c := range s {
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F')) {
			return false
		}
	}
	return true
}

func isPrintable(b []byte) bool {
	for _, c := range b {
		if c < 0x20 && c != '\n' && c != '\r' && c != '\t' {
			return false
		}
	}
	return true
}
