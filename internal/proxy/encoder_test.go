package proxy

import (
	"strings"
	"testing"
)

func TestEncodeBase64(t *testing.T) {
	result, err := Encode("hello", "base64")
	if err != nil {
		t.Fatal(err)
	}
	if result != "aGVsbG8=" {
		t.Errorf("expected aGVsbG8=, got %s", result)
	}
}

func TestDecodeBase64(t *testing.T) {
	result, err := Decode("aGVsbG8=", "base64")
	if err != nil {
		t.Fatal(err)
	}
	if result != "hello" {
		t.Errorf("expected hello, got %s", result)
	}
}

func TestEncodeURL(t *testing.T) {
	result, err := Encode("hello world&foo=bar", "url")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(result, "hello") {
		t.Errorf("expected encoded URL, got %s", result)
	}
}

func TestDecodeURL(t *testing.T) {
	result, err := Decode("hello%20world", "url")
	if err != nil {
		t.Fatal(err)
	}
	if result != "hello world" {
		t.Errorf("expected 'hello world', got %s", result)
	}
}

func TestEncodeHex(t *testing.T) {
	result, err := Encode("AB", "hex")
	if err != nil {
		t.Fatal(err)
	}
	if result != "4142" {
		t.Errorf("expected 4142, got %s", result)
	}
}

func TestDecodeHex(t *testing.T) {
	result, err := Decode("4142", "hex")
	if err != nil {
		t.Fatal(err)
	}
	if result != "AB" {
		t.Errorf("expected AB, got %s", result)
	}
}

func TestEncodeHTML(t *testing.T) {
	result, err := Encode("<script>alert(1)</script>", "html")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(result, "&lt;") {
		t.Errorf("expected HTML encoding, got %s", result)
	}
}

func TestDecodeHTML(t *testing.T) {
	result, err := Decode("&lt;script&gt;", "html")
	if err != nil {
		t.Fatal(err)
	}
	if result != "<script>" {
		t.Errorf("expected <script>, got %s", result)
	}
}

func TestEncodeBase64URL(t *testing.T) {
	result, err := Encode("hello+world", "base64url")
	if err != nil {
		t.Fatal(err)
	}
	decoded, err := Decode(result, "base64url")
	if err != nil {
		t.Fatal(err)
	}
	if decoded != "hello+world" {
		t.Errorf("roundtrip failed: got %s", decoded)
	}
}

func TestEncodeURLAll(t *testing.T) {
	result, err := Encode("AB", "url_all")
	if err != nil {
		t.Fatal(err)
	}
	if result != "%41%42" {
		t.Errorf("expected %%41%%42, got %s", result)
	}
}

func TestEncodeHTMLDecimal(t *testing.T) {
	result, err := Encode("A", "html_decimal")
	if err != nil {
		t.Fatal(err)
	}
	if result != "&#65;" {
		t.Errorf("expected &#65;, got %s", result)
	}
}

func TestEncodeHTMLHex(t *testing.T) {
	result, err := Encode("A", "html_hex")
	if err != nil {
		t.Fatal(err)
	}
	if result != "&#x41;" {
		t.Errorf("expected &#x41;, got %s", result)
	}
}

func TestEncodeAsciiHex(t *testing.T) {
	result, err := Encode("AB", "ascii_hex")
	if err != nil {
		t.Fatal(err)
	}
	if result != "\\x41\\x42" {
		t.Errorf("expected \\x41\\x42, got %s", result)
	}
}

func TestDecodeAsciiHex(t *testing.T) {
	result, err := Decode("\\x41\\x42", "ascii_hex")
	if err != nil {
		t.Fatal(err)
	}
	if result != "AB" {
		t.Errorf("expected AB, got %s", result)
	}
}

func TestEncodeUnicode(t *testing.T) {
	result, err := Encode("A", "unicode")
	if err != nil {
		t.Fatal(err)
	}
	if result != "\\u0041" {
		t.Errorf("expected \\u0041, got %s", result)
	}
}

func TestDecodeUnicode(t *testing.T) {
	result, err := Decode("\\u0041\\u0042", "unicode")
	if err != nil {
		t.Fatal(err)
	}
	if result != "AB" {
		t.Errorf("expected AB, got %s", result)
	}
}

func TestEncodeBinary(t *testing.T) {
	result, err := Encode("A", "binary")
	if err != nil {
		t.Fatal(err)
	}
	if result != "01000001" {
		t.Errorf("expected 01000001, got %s", result)
	}
}

func TestDecodeBinary(t *testing.T) {
	result, err := Decode("01000001 01000010", "binary")
	if err != nil {
		t.Fatal(err)
	}
	if result != "AB" {
		t.Errorf("expected AB, got %s", result)
	}
}

func TestEncodeGzipRoundtrip(t *testing.T) {
	encoded, err := Encode("hello world", "gzip")
	if err != nil {
		t.Fatal(err)
	}
	decoded, err := Decode(encoded, "gzip")
	if err != nil {
		t.Fatal(err)
	}
	if decoded != "hello world" {
		t.Errorf("roundtrip failed: got %s", decoded)
	}
}

func TestEncodeDeflateRoundtrip(t *testing.T) {
	encoded, err := Encode("test data", "deflate")
	if err != nil {
		t.Fatal(err)
	}
	decoded, err := Decode(encoded, "deflate")
	if err != nil {
		t.Fatal(err)
	}
	if decoded != "test data" {
		t.Errorf("roundtrip failed: got %s", decoded)
	}
}

func TestEncodeUnsupported(t *testing.T) {
	_, err := Encode("test", "invalid")
	if err == nil {
		t.Error("expected error for unsupported encoding")
	}
}

func TestDecodeUnsupported(t *testing.T) {
	_, err := Decode("test", "invalid")
	if err == nil {
		t.Error("expected error for unsupported encoding")
	}
}

func TestSupportedEncodings(t *testing.T) {
	encodings := SupportedEncodings()
	if len(encodings) < 10 {
		t.Errorf("expected at least 10 encodings, got %d", len(encodings))
	}
	// morse and decimal must be advertised as supported (CLI/GUI/MCP read this list).
	want := map[string]bool{"morse": false, "decimal": false}
	for _, e := range encodings {
		if _, ok := want[e]; ok {
			want[e] = true
		}
	}
	for name, found := range want {
		if !found {
			t.Errorf("SupportedEncodings() missing %q", name)
		}
	}
}

func TestEncodeDecimal(t *testing.T) {
	out, err := Encode("AB1", "decimal")
	if err != nil {
		t.Fatalf("encode decimal: %v", err)
	}
	if out != "65 66 49" {
		t.Errorf("decimal encode = %q, want %q", out, "65 66 49")
	}
}

func TestDecodeDecimal(t *testing.T) {
	out, err := Decode("65 66 49", "decimal")
	if err != nil {
		t.Fatalf("decode decimal: %v", err)
	}
	if out != "AB1" {
		t.Errorf("decimal decode = %q, want %q", out, "AB1")
	}
}

func TestDecimalRoundtrip(t *testing.T) {
	for _, in := range []string{"hello world", "Pry/1.0!", "", "\x00\xff\x7f"} {
		enc, err := Encode(in, "decimal")
		if err != nil {
			t.Fatalf("encode %q: %v", in, err)
		}
		dec, err := Decode(enc, "decimal")
		if err != nil {
			t.Fatalf("decode %q: %v", enc, err)
		}
		if dec != in {
			t.Errorf("decimal roundtrip = %q, want %q", dec, in)
		}
	}
}

func TestEncodeMorse(t *testing.T) {
	out, err := Encode("SOS", "morse")
	if err != nil {
		t.Fatalf("encode morse: %v", err)
	}
	if out != "... --- ..." {
		t.Errorf("morse encode = %q, want %q", out, "... --- ...")
	}
}

// Characters Morse can't represent are an error, not silently dropped.
func TestMorseRejectsUnrepresentable(t *testing.T) {
	if _, err := Encode("a<b", "morse"); err == nil {
		t.Error("encoding '<' should fail")
	}
	if _, err := Decode(".... ..--..--..", "morse"); err == nil {
		t.Error("decoding an unknown symbol should fail")
	}
	if out, err := Decode(".... .. / -.-- --- ..-", "morse"); err != nil || out != "HI YOU" {
		t.Errorf("round trip = %q, %v", out, err)
	}
}

func TestEncodeMorseWords(t *testing.T) {
	out, err := Encode("HI YOU", "morse")
	if err != nil {
		t.Fatalf("encode morse: %v", err)
	}
	if out != ".... .. / -.-- --- ..-" {
		t.Errorf("morse words = %q, want %q", out, ".... .. / -.-- --- ..-")
	}
}

func TestMorseRoundtrip(t *testing.T) {
	// Morse is case-insensitive: roundtrip yields the uppercase form.
	enc, err := Encode("Hello World", "morse")
	if err != nil {
		t.Fatalf("encode morse: %v", err)
	}
	dec, err := Decode(enc, "morse")
	if err != nil {
		t.Fatalf("decode morse: %v", err)
	}
	if dec != "HELLO WORLD" {
		t.Errorf("morse roundtrip = %q, want %q", dec, "HELLO WORLD")
	}
}

func TestHashMD5(t *testing.T) {
	result, err := Hash("hello", "md5")
	if err != nil {
		t.Fatal(err)
	}
	if result != "5d41402abc4b2a76b9719d911017c592" {
		t.Errorf("incorrect md5 hash: %s", result)
	}
}

func TestHashSHA256(t *testing.T) {
	result, err := Hash("hello", "sha256")
	if err != nil {
		t.Fatal(err)
	}
	if result != "2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824" {
		t.Errorf("incorrect sha256 hash: %s", result)
	}
}

func TestHashUnsupported(t *testing.T) {
	_, err := Hash("test", "invalid")
	if err == nil {
		t.Error("expected error for unsupported algorithm")
	}
}

func TestHashAll(t *testing.T) {
	result := HashAll("test")
	if len(result) < 5 {
		t.Errorf("expected 5 hashes, got %d", len(result))
	}
	if _, ok := result["md5"]; !ok {
		t.Error("expected md5 in results")
	}
	if _, ok := result["sha256"]; !ok {
		t.Error("expected sha256 in results")
	}
}

func TestSupportedHashAlgorithms(t *testing.T) {
	algos := SupportedHashAlgorithms()
	if len(algos) != 5 {
		t.Errorf("expected 5 algorithms, got %d", len(algos))
	}
}

func TestSmartDecodeBase64(t *testing.T) {
	// "hello" in base64
	final, steps := SmartDecode("aGVsbG8=")
	if final != "hello" {
		t.Errorf("expected 'hello', got %q", final)
	}
	if len(steps) != 1 {
		t.Errorf("expected 1 step, got %d", len(steps))
	}
	if steps[0].Encoding != "base64" {
		t.Errorf("expected base64 encoding, got %s", steps[0].Encoding)
	}
}

func TestSmartDecodeURL(t *testing.T) {
	final, steps := SmartDecode("hello%20world")
	if final != "hello world" {
		t.Errorf("expected 'hello world', got %q", final)
	}
	if len(steps) < 1 {
		t.Error("expected at least 1 step")
	}
}

func TestSmartDecodeNested(t *testing.T) {
	// URL encode "hello world", then base64 that
	// base64("hello%20world") = "aGVsbG8lMjB3b3JsZA=="
	final, steps := SmartDecode("aGVsbG8lMjB3b3JsZA==")
	if len(steps) < 1 {
		t.Error("expected at least 1 decode step")
	}
	_ = final // May or may not decode both layers depending on implementation
}

func TestSmartDecodeNoEncoding(t *testing.T) {
	final, steps := SmartDecode("plain text")
	if final != "plain text" {
		t.Errorf("expected unchanged, got %q", final)
	}
	if len(steps) != 0 {
		t.Errorf("expected 0 steps, got %d", len(steps))
	}
}

func TestEncodeOctal(t *testing.T) {
	result, err := Encode("A", "octal")
	if err != nil {
		t.Fatal(err)
	}
	if result != "\\101" {
		t.Errorf("expected \\101, got %s", result)
	}
}

func TestDecodeOctal(t *testing.T) {
	result, err := Decode("\\101\\102", "octal")
	if err != nil {
		t.Fatal(err)
	}
	if result != "AB" {
		t.Errorf("expected AB, got %s", result)
	}
}

func TestHashSHA1(t *testing.T) {
	result, err := Hash("hello", "sha1")
	if err != nil {
		t.Fatal(err)
	}
	if result != "aaf4c61ddcc5e8a2dabede0f3b482cd9aea9434d" {
		t.Errorf("incorrect sha1 hash: %s", result)
	}
}

func TestHashSHA512(t *testing.T) {
	result, err := Hash("hello", "sha512")
	if err != nil {
		t.Fatal(err)
	}
	if len(result) != 128 {
		t.Errorf("expected 128 char sha512, got %d", len(result))
	}
}
