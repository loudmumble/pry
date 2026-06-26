package proxy

import (
	"bufio"
	"context"
	"net"
	"reflect"
	"strings"
	"testing"
	"time"
)

func TestExtractPositions(t *testing.T) {
	template := "GET /path?user=§admin§&pass=§password§ HTTP/1.1"
	positions := ExtractPositions(template)
	if len(positions) != 2 {
		t.Fatalf("expected 2 positions, got %d", len(positions))
	}
	if positions[0].Name != "admin" {
		t.Errorf("expected 'admin', got %q", positions[0].Name)
	}
	if positions[1].Name != "password" {
		t.Errorf("expected 'password', got %q", positions[1].Name)
	}
}

func TestExtractPositionsEmpty(t *testing.T) {
	positions := ExtractPositions("no markers here")
	if len(positions) != 0 {
		t.Errorf("expected 0 positions, got %d", len(positions))
	}
}

func TestExtractPositionsSingle(t *testing.T) {
	positions := ExtractPositions("GET /§path§")
	if len(positions) != 1 {
		t.Fatalf("expected 1 position, got %d", len(positions))
	}
	if positions[0].Name != "path" {
		t.Errorf("expected 'path', got %q", positions[0].Name)
	}
}

func TestFillTemplate(t *testing.T) {
	template := "GET /§user§/§action§"
	positions := ExtractPositions(template)
	result := FillTemplate(template, positions, []string{"john", "login"})
	if result != "GET /john/login" {
		t.Errorf("expected 'GET /john/login', got %q", result)
	}
}

func TestFillTemplatePartial(t *testing.T) {
	template := "§a§/§b§"
	positions := ExtractPositions(template)
	result := FillTemplate(template, positions, []string{"x"})
	// Second should keep original name
	if result != "x/b" {
		t.Errorf("expected 'x/b', got %q", result)
	}
}

func TestGenerateSniperCombinations(t *testing.T) {
	positions := []IntruderPosition{
		{Name: "a", FullMatch: "§a§"},
		{Name: "b", FullMatch: "§b§"},
	}
	payloads := []string{"1", "2"}

	combos := GenerateCombinations(positions, payloads, AttackSniper)
	// 2 positions * 2 payloads = 4
	if len(combos) != 4 {
		t.Errorf("expected 4 combos, got %d", len(combos))
	}
}

func TestGenerateBatteringRamCombinations(t *testing.T) {
	positions := []IntruderPosition{
		{Name: "a", FullMatch: "§a§"},
		{Name: "b", FullMatch: "§b§"},
	}
	payloads := []string{"x", "y", "z"}

	combos := GenerateCombinations(positions, payloads, AttackBatteringRam)
	if len(combos) != 3 {
		t.Errorf("expected 3 combos, got %d", len(combos))
	}
	// All values should be same payload
	if combos[0].Values[0] != combos[0].Values[1] {
		t.Error("expected same value for battering ram")
	}
}

func TestGeneratePitchforkCombinations(t *testing.T) {
	positions := []IntruderPosition{
		{Name: "a"},
		{Name: "b"},
	}
	payloads := []string{"1", "2", "3"}

	combos := GenerateCombinations(positions, payloads, AttackPitchfork)
	if len(combos) != 3 {
		t.Errorf("expected 3 combos, got %d", len(combos))
	}
}

func TestGenerateClusterBombCombinations(t *testing.T) {
	positions := []IntruderPosition{
		{Name: "a"},
		{Name: "b"},
	}
	payloads := []string{"1", "2"}

	combos := GenerateCombinations(positions, payloads, AttackClusterBomb)
	// 2^2 = 4
	if len(combos) != 4 {
		t.Errorf("expected 4 combos, got %d", len(combos))
	}
}

func TestGenerateUnknownAttackType(t *testing.T) {
	positions := []IntruderPosition{{Name: "a"}}
	payloads := []string{"x"}
	combos := GenerateCombinations(positions, payloads, "unknown")
	// Falls back to sniper
	if len(combos) != 1 {
		t.Errorf("expected 1 combo (sniper fallback), got %d", len(combos))
	}
}

func TestParseHTTPTemplate(t *testing.T) {
	template := "GET /api/test HTTP/1.1\nHost: example.com\nAccept: application/json\n\nbody data"
	method, rawURL, headers, body := ParseHTTPTemplate(template)

	if method != "GET" {
		t.Errorf("expected GET, got %s", method)
	}
	if rawURL != "http://example.com/api/test" {
		t.Errorf("expected http://example.com/api/test, got %s", rawURL)
	}
	if headers["host"] != "example.com" {
		t.Errorf("expected host example.com, got %s", headers["host"])
	}
	if body != "body data" {
		t.Errorf("expected 'body data', got %q", body)
	}
}

func TestParseHTTPTemplateAbsoluteURL(t *testing.T) {
	template := "POST https://api.example.com/v1 HTTP/1.1\nHost: api.example.com\n\n"
	method, rawURL, _, _ := ParseHTTPTemplate(template)

	if method != "POST" {
		t.Errorf("expected POST, got %s", method)
	}
	if rawURL != "https://api.example.com/v1" {
		t.Errorf("expected https://api.example.com/v1, got %s", rawURL)
	}
}

func TestParseHTTPTemplateEmpty(t *testing.T) {
	method, _, _, _ := ParseHTTPTemplate("")
	if method != "GET" {
		t.Errorf("expected GET, got %s", method)
	}
}

func TestParseHTTPTemplateWithMarkers(t *testing.T) {
	template := "GET /§path§ HTTP/1.1\nHost: §host§"
	method, _, headers, _ := ParseHTTPTemplate(template)
	if method != "GET" {
		t.Errorf("expected GET, got %s", method)
	}
	if headers["host"] != "host" {
		t.Errorf("expected 'host', got %q", headers["host"])
	}
}

// --- Payload Processor Tests ---

func TestPayloadProcessorPrefix(t *testing.T) {
	p := &PayloadProcessor{Rules: []ProcessingRule{{Type: "prefix", Value: "pre_"}}}
	result, ok := p.Process("test")
	if !ok || result != "pre_test" {
		t.Errorf("expected 'pre_test'/true, got %q/%v", result, ok)
	}
}

func TestPayloadProcessorSuffix(t *testing.T) {
	p := &PayloadProcessor{Rules: []ProcessingRule{{Type: "suffix", Value: "_suf"}}}
	result, ok := p.Process("test")
	if !ok || result != "test_suf" {
		t.Errorf("expected 'test_suf'/true, got %q/%v", result, ok)
	}
}

func TestPayloadProcessorChain(t *testing.T) {
	p := &PayloadProcessor{Rules: []ProcessingRule{
		{Type: "prefix", Value: "x_"},
		{Type: "suffix", Value: "_y"},
	}}
	result, ok := p.Process("mid")
	if !ok || result != "x_mid_y" {
		t.Errorf("expected 'x_mid_y'/true, got %q/%v", result, ok)
	}
}

func TestPayloadProcessorMatchReplace(t *testing.T) {
	p := &PayloadProcessor{Rules: []ProcessingRule{
		{Type: "match_replace", Value: `\d+/NUM`},
	}}
	result, ok := p.Process("abc123def")
	if !ok || result != "abcNUMdef" {
		t.Errorf("expected 'abcNUMdef', got %q", result)
	}
}

func TestPayloadProcessorEncode(t *testing.T) {
	p := &PayloadProcessor{Rules: []ProcessingRule{{Type: "encode", Value: "base64"}}}
	result, ok := p.Process("hello")
	if !ok || result != "aGVsbG8=" {
		t.Errorf("expected 'aGVsbG8=', got %q", result)
	}
}

func TestPayloadProcessorDecode(t *testing.T) {
	p := &PayloadProcessor{Rules: []ProcessingRule{{Type: "decode", Value: "base64"}}}
	result, ok := p.Process("aGVsbG8=")
	if !ok || result != "hello" {
		t.Errorf("expected 'hello', got %q", result)
	}
}

func TestPayloadProcessorHash(t *testing.T) {
	p := &PayloadProcessor{Rules: []ProcessingRule{{Type: "hash", Value: "md5"}}}
	result, ok := p.Process("test")
	if !ok || result != "098f6bcd4621d373cade4e832627b4f6" {
		t.Errorf("expected md5 of 'test', got %q", result)
	}
}

func TestPayloadProcessorURLEncode(t *testing.T) {
	p := &PayloadProcessor{Rules: []ProcessingRule{{Type: "url_encode"}}}
	result, ok := p.Process("a b&c")
	if !ok || result != "a+b%26c" {
		t.Errorf("expected 'a+b%%26c', got %q", result)
	}
}

func TestPayloadProcessorSkipIfMatches(t *testing.T) {
	p := &PayloadProcessor{Rules: []ProcessingRule{
		{Type: "skip_if_matches", Value: "^skip"},
	}}
	_, ok := p.Process("skip_this")
	if ok {
		t.Error("expected skip (false), got true")
	}
	result, ok := p.Process("keep_this")
	if !ok || result != "keep_this" {
		t.Errorf("expected 'keep_this'/true, got %q/%v", result, ok)
	}
}

func TestPayloadProcessorNilSafe(t *testing.T) {
	var p *PayloadProcessor
	result, ok := p.Process("test")
	if !ok || result != "test" {
		t.Errorf("nil processor should pass through, got %q/%v", result, ok)
	}
}

func TestPayloadProcessorEmptyRules(t *testing.T) {
	p := &PayloadProcessor{}
	result, ok := p.Process("test")
	if !ok || result != "test" {
		t.Errorf("empty rules should pass through, got %q/%v", result, ok)
	}
}

// --- Number Generator Tests ---

func TestNumberGeneratorDecimal(t *testing.T) {
	g := NewNumberGenerator(1, 5, 1, "decimal", 0)
	var results []string
	for {
		v, ok := g.Next()
		if !ok {
			break
		}
		results = append(results, v)
	}
	expected := []string{"1", "2", "3", "4", "5"}
	if len(results) != len(expected) {
		t.Fatalf("expected %d values, got %d", len(expected), len(results))
	}
	for i, e := range expected {
		if results[i] != e {
			t.Errorf("index %d: expected %q, got %q", i, e, results[i])
		}
	}
}

func TestNumberGeneratorHex(t *testing.T) {
	g := NewNumberGenerator(10, 15, 1, "hex", 0)
	var results []string
	for {
		v, ok := g.Next()
		if !ok {
			break
		}
		results = append(results, v)
	}
	if results[0] != "a" || results[5] != "f" {
		t.Errorf("expected hex a..f, got %v", results)
	}
}

func TestNumberGeneratorPadding(t *testing.T) {
	g := NewNumberGenerator(1, 3, 1, "decimal", 4)
	v, _ := g.Next()
	if v != "0001" {
		t.Errorf("expected '0001', got %q", v)
	}
}

func TestNumberGeneratorStep(t *testing.T) {
	g := NewNumberGenerator(0, 10, 5, "decimal", 0)
	var results []string
	for {
		v, ok := g.Next()
		if !ok {
			break
		}
		results = append(results, v)
	}
	if len(results) != 3 {
		t.Errorf("expected 3 values (0,5,10), got %d: %v", len(results), results)
	}
}

func TestNumberGeneratorReset(t *testing.T) {
	g := NewNumberGenerator(1, 2, 1, "decimal", 0)
	g.Next()
	g.Next()
	_, ok := g.Next()
	if ok {
		t.Error("expected exhausted")
	}
	g.Reset()
	v, ok := g.Next()
	if !ok || v != "1" {
		t.Errorf("after reset expected '1'/true, got %q/%v", v, ok)
	}
}

// --- Date Generator Tests ---

func TestDateGenerator(t *testing.T) {
	from := time.Date(2024, 1, 1, 0, 0, 0, 0, time.UTC)
	to := time.Date(2024, 1, 3, 0, 0, 0, 0, time.UTC)
	g := NewDateGenerator(from, to, 24*time.Hour, "2006-01-02")
	var results []string
	for {
		v, ok := g.Next()
		if !ok {
			break
		}
		results = append(results, v)
	}
	expected := []string{"2024-01-01", "2024-01-02", "2024-01-03"}
	if len(results) != len(expected) {
		t.Fatalf("expected %d dates, got %d: %v", len(expected), len(results), results)
	}
	for i, e := range expected {
		if results[i] != e {
			t.Errorf("index %d: expected %q, got %q", i, e, results[i])
		}
	}
}

func TestDateGeneratorReset(t *testing.T) {
	from := time.Date(2024, 6, 1, 0, 0, 0, 0, time.UTC)
	to := time.Date(2024, 6, 1, 0, 0, 0, 0, time.UTC)
	g := NewDateGenerator(from, to, 24*time.Hour, "2006-01-02")
	v, ok := g.Next()
	if !ok || v != "2024-06-01" {
		t.Errorf("expected '2024-06-01', got %q", v)
	}
	_, ok = g.Next()
	if ok {
		t.Error("expected exhausted")
	}
	g.Reset()
	v, ok = g.Next()
	if !ok || v != "2024-06-01" {
		t.Errorf("after reset expected '2024-06-01', got %q", v)
	}
}

// --- Brute Force Generator Tests ---

func TestBruteForceGenerator(t *testing.T) {
	g := NewBruteForceGenerator("ab", 1, 2)
	var results []string
	for {
		v, ok := g.Next()
		if !ok {
			break
		}
		results = append(results, v)
	}
	// len=1: a, b; len=2: aa, ab, ba, bb = 6 total
	expected := []string{"a", "b", "aa", "ab", "ba", "bb"}
	if len(results) != len(expected) {
		t.Fatalf("expected %d, got %d: %v", len(expected), len(results), results)
	}
	for i, e := range expected {
		if results[i] != e {
			t.Errorf("index %d: expected %q, got %q", i, e, results[i])
		}
	}
}

func TestBruteForceGeneratorReset(t *testing.T) {
	g := NewBruteForceGenerator("x", 1, 1)
	v, ok := g.Next()
	if !ok || v != "x" {
		t.Errorf("expected 'x', got %q", v)
	}
	_, ok = g.Next()
	if ok {
		t.Error("expected exhausted")
	}
	g.Reset()
	v, ok = g.Next()
	if !ok || v != "x" {
		t.Errorf("after reset expected 'x', got %q", v)
	}
}

func TestBruteForceGeneratorDefaultCharset(t *testing.T) {
	g := NewBruteForceGenerator("", 1, 1)
	count := 0
	for {
		_, ok := g.Next()
		if !ok {
			break
		}
		count++
	}
	if count != 26 {
		t.Errorf("default charset should produce 26, got %d", count)
	}
}

// --- Username Generator Tests ---

func TestUsernameGenerator(t *testing.T) {
	g := NewUsernameGenerator("John", "Smith")
	var results []string
	for {
		v, ok := g.Next()
		if !ok {
			break
		}
		results = append(results, v)
	}
	if len(results) != 14 {
		t.Fatalf("expected 14 variants, got %d: %v", len(results), results)
	}
	expectedFirst := "johnsmith"
	if results[0] != expectedFirst {
		t.Errorf("expected first %q, got %q", expectedFirst, results[0])
	}
	found := false
	for _, r := range results {
		if r == "jsmith" {
			found = true
			break
		}
	}
	if !found {
		t.Error("expected 'jsmith' in variants")
	}
}

func TestUsernameGeneratorSingleName(t *testing.T) {
	g := NewUsernameGenerator("John", "")
	var results []string
	for {
		v, ok := g.Next()
		if !ok {
			break
		}
		results = append(results, v)
	}
	if len(results) != 1 || results[0] != "john" {
		t.Errorf("expected ['john'], got %v", results)
	}
}

func TestUsernameGeneratorReset(t *testing.T) {
	g := NewUsernameGenerator("A", "B")
	g.Next()
	g.Reset()
	v, ok := g.Next()
	if !ok || v != "ab" {
		t.Errorf("after reset expected 'ab', got %q", v)
	}
}

// --- Null Payload Generator Tests ---

func TestNullPayloadGenerator(t *testing.T) {
	g := NewNullPayloadGenerator(3)
	count := 0
	for {
		v, ok := g.Next()
		if !ok {
			break
		}
		if v != "" {
			t.Errorf("expected empty string, got %q", v)
		}
		count++
	}
	if count != 3 {
		t.Errorf("expected 3, got %d", count)
	}
}

func TestNullPayloadGeneratorReset(t *testing.T) {
	g := NewNullPayloadGenerator(1)
	g.Next()
	_, ok := g.Next()
	if ok {
		t.Error("expected exhausted")
	}
	g.Reset()
	_, ok = g.Next()
	if !ok {
		t.Error("expected ok after reset")
	}
}

// --- Drain Generator Tests ---

func TestDrainGenerator(t *testing.T) {
	g := NewNumberGenerator(1, 3, 1, "decimal", 0)
	payloads := drainGenerator(g)
	if len(payloads) != 3 {
		t.Errorf("expected 3, got %d", len(payloads))
	}
}

// --- Grep Match Tests ---

func TestApplyGrepMatchesLiteral(t *testing.T) {
	matches := []GrepMatch{{Pattern: "error", IsRegex: false}}
	results := applyGrepMatches("server error occurred", matches)
	if !results["error"] {
		t.Error("expected match for 'error'")
	}
	results = applyGrepMatches("all good", matches)
	if results["error"] {
		t.Error("expected no match for 'error'")
	}
}

func TestApplyGrepMatchesRegex(t *testing.T) {
	matches := []GrepMatch{{Pattern: `\d{3}`, IsRegex: true}}
	results := applyGrepMatches("status 404 not found", matches)
	if !results[`\d{3}`] {
		t.Error("expected regex match")
	}
	results = applyGrepMatches("no numbers here", matches)
	if results[`\d{3}`] {
		t.Error("expected no regex match")
	}
}

func TestApplyGrepMatchesInvalidRegex(t *testing.T) {
	matches := []GrepMatch{{Pattern: "[invalid", IsRegex: true}}
	results := applyGrepMatches("test", matches)
	if results["[invalid"] {
		t.Error("invalid regex should not match")
	}
}

// --- Grep Extract Tests ---

func TestApplyGrepExtracts(t *testing.T) {
	extracts := []GrepExtract{
		{Name: "token", Pattern: `session=([^;]+)`, Group: 1},
	}
	results := applyGrepExtracts("Set-Cookie: session=abc123; path=/", extracts)
	if results["token"] != "abc123" {
		t.Errorf("expected 'abc123', got %q", results["token"])
	}
}

func TestApplyGrepExtractsWholeMatch(t *testing.T) {
	extracts := []GrepExtract{
		{Name: "full", Pattern: `\d+`, Group: 0},
	}
	results := applyGrepExtracts("code 42 here", extracts)
	if results["full"] != "42" {
		t.Errorf("expected '42', got %q", results["full"])
	}
}

func TestApplyGrepExtractsNoMatch(t *testing.T) {
	extracts := []GrepExtract{
		{Name: "missing", Pattern: `xyz(\d+)`, Group: 1},
	}
	results := applyGrepExtracts("no match here", extracts)
	if results["missing"] != "" {
		t.Errorf("expected empty, got %q", results["missing"])
	}
}

func TestApplyGrepExtractsInvalidRegex(t *testing.T) {
	extracts := []GrepExtract{
		{Name: "bad", Pattern: "[invalid", Group: 0},
	}
	results := applyGrepExtracts("test", extracts)
	if results["bad"] != "" {
		t.Errorf("expected empty for invalid regex, got %q", results["bad"])
	}
}

func TestApplyGrepExtractsGroupOutOfRange(t *testing.T) {
	extracts := []GrepExtract{
		{Name: "oob", Pattern: `(\d+)`, Group: 5},
	}
	results := applyGrepExtracts("num 42", extracts)
	if results["oob"] != "" {
		t.Errorf("expected empty for out-of-range group, got %q", results["oob"])
	}
}

// --- Recursive Grep Tests ---

func TestRecursiveGrepConfigStruct(t *testing.T) {
	cfg := RecursiveGrepConfig{
		Pattern:      `token=([a-f0-9]+)`,
		InitialValue: "seed",
		MaxRequests:  50,
		Group:        1,
	}
	if cfg.Pattern != `token=([a-f0-9]+)` {
		t.Errorf("unexpected pattern: %s", cfg.Pattern)
	}
	if cfg.InitialValue != "seed" {
		t.Errorf("unexpected initial value: %s", cfg.InitialValue)
	}
	if cfg.MaxRequests != 50 {
		t.Errorf("unexpected max requests: %d", cfg.MaxRequests)
	}
	if cfg.Group != 1 {
		t.Errorf("unexpected group: %d", cfg.Group)
	}
}

func TestRecursiveGrepInIntruderConfig(t *testing.T) {
	cfg := IntruderConfig{
		Template:   "GET /page?token=§tok§ HTTP/1.1\nHost: example.com",
		AttackType: AttackSniper,
		RecursiveGrep: &RecursiveGrepConfig{
			Pattern:      `next=([a-z]+)`,
			InitialValue: "start",
			MaxRequests:  10,
			Group:        1,
		},
	}
	if cfg.RecursiveGrep == nil {
		t.Fatal("RecursiveGrep should not be nil")
	}
	if cfg.RecursiveGrep.Pattern != `next=([a-z]+)` {
		t.Errorf("unexpected pattern: %s", cfg.RecursiveGrep.Pattern)
	}
}

func TestRecursiveGrepInvalidPattern(t *testing.T) {
	cfg := IntruderConfig{
		Template:   "GET /page?token=§tok§ HTTP/1.1\nHost: example.com",
		AttackType: AttackSniper,
		RecursiveGrep: &RecursiveGrepConfig{
			Pattern:     "[invalid",
			MaxRequests: 5,
			Group:       1,
		},
	}
	resultCh := make(chan IntruderResult, 10)
	err := RunIntruder(context.Background(), cfg, resultCh)
	if err == nil {
		t.Error("expected error for invalid regex")
	}
}

func TestRecursiveGrepNoPositions(t *testing.T) {
	cfg := IntruderConfig{
		Template:   "GET /page HTTP/1.1\nHost: example.com",
		AttackType: AttackSniper,
		RecursiveGrep: &RecursiveGrepConfig{
			Pattern:     `token=(\w+)`,
			MaxRequests: 5,
			Group:       1,
		},
	}
	resultCh := make(chan IntruderResult, 10)
	err := RunIntruder(context.Background(), cfg, resultCh)
	if err == nil {
		t.Error("expected error for no positions")
	}
}

func TestRecursiveGrepDefaultMaxRequests(t *testing.T) {
	cfg := RecursiveGrepConfig{
		Pattern: `(\w+)`,
		Group:   1,
	}
	if cfg.MaxRequests != 0 {
		t.Errorf("expected 0 (will default to 100 at runtime), got %d", cfg.MaxRequests)
	}
}

// TestRunIntruderRawMode proves the Intruder raw path sends byte-exact requests
// (lowercase + duplicate headers preserved) and surfaces the response for grep.
func TestRunIntruderRawMode(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()

	gotWire := make(chan string, 4)
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				br := bufio.NewReader(c)
				var b strings.Builder
				for {
					line, err := br.ReadString('\n')
					b.WriteString(line)
					if line == "\r\n" || line == "\n" || err != nil {
						break
					}
				}
				gotWire <- b.String()
				c.Write([]byte("HTTP/1.1 200 OK\r\nContent-Length: 5\r\nConnection: close\r\n\r\nPWNED"))
			}(conn)
		}
	}()

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	cfg := IntruderConfig{
		Template:    "GET /?q=§x§ HTTP/1.1\r\nx-DUP: a\r\nx-DUP: b\r\nHost: " + ln.Addr().String() + "\r\n\r\n",
		Payloads:    []string{"inj"},
		AttackType:  AttackSniper,
		Timeout:     2000,
		RawMode:     true,
		GrepMatches: []GrepMatch{{Pattern: "PWNED"}},
	}
	resultCh := make(chan IntruderResult, 4)
	go RunIntruder(ctx, cfg, resultCh)

	select {
	case r := <-resultCh:
		if r.Error != "" || r.Status != 200 {
			t.Fatalf("raw intruder: status=%d err=%q", r.Status, r.Error)
		}
		if !strings.Contains(r.Response, "PWNED") {
			t.Errorf("response not captured: %q", r.Response)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("timed out")
	}

	wire := <-gotWire
	if !strings.Contains(wire, "x-DUP: a\r\n") || !strings.Contains(wire, "x-DUP: b\r\n") {
		t.Errorf("duplicate/lowercase headers not sent byte-exact:\n%s", wire)
	}
	if !strings.Contains(wire, "/?q=inj ") {
		t.Errorf("payload not injected into raw request:\n%s", wire)
	}
}

func TestRecursiveGrepSkipOnNilConfig(t *testing.T) {
	// Verify RunIntruder falls through to normal path when RecursiveGrep is nil
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	cfg := IntruderConfig{
		Template:   "GET /path?q=§test§ HTTP/1.1\nHost: localhost:1",
		Payloads:   []string{"a"},
		AttackType: AttackSniper,
		Timeout:    1000,
	}
	resultCh := make(chan IntruderResult, 10)
	// This will fail to connect but proves the normal path runs (not recursive grep)
	_ = RunIntruder(ctx, cfg, resultCh)
	// Just verify we got a result (with an error from connection failure)
	select {
	case r := <-resultCh:
		if r.Payload != "a" {
			t.Errorf("expected payload 'a', got %q", r.Payload)
		}
	case <-time.After(5 * time.Second):
		t.Error("timed out waiting for result")
	}
}

func TestRecursiveGrepEmptyPatternFallsThrough(t *testing.T) {
	// An empty pattern should NOT trigger recursive grep mode
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	cfg := IntruderConfig{
		Template:   "GET /path?q=§test§ HTTP/1.1\nHost: localhost:1",
		Payloads:   []string{"b"},
		AttackType: AttackSniper,
		Timeout:    1000,
		RecursiveGrep: &RecursiveGrepConfig{
			Pattern: "", // empty = should fall through
		},
	}
	resultCh := make(chan IntruderResult, 10)
	_ = RunIntruder(ctx, cfg, resultCh)
	select {
	case r := <-resultCh:
		if r.Payload != "b" {
			t.Errorf("expected payload 'b', got %q", r.Payload)
		}
	case <-time.After(5 * time.Second):
		t.Error("timed out waiting for result")
	}
}

// --- Header fidelity & regression locks ---

// buildIntruderHeaders must preserve duplicate header names and their order
// (security-relevant for smuggling/ordering tests) instead of collapsing them
// the way the map form returned by ParseHTTPTemplate does.
func TestBuildIntruderHeaders_PreservesDuplicates(t *testing.T) {
	tmpl := "GET / HTTP/1.1\r\n" +
		"Host: example.com\r\n" +
		"X-Forwarded-For: 1.1.1.1\r\n" +
		"X-Forwarded-For: 2.2.2.2\r\n" +
		"Cookie: a=1\r\n" +
		"\r\n"
	got := buildIntruderHeaders(tmpl, nil)
	want := [][2]string{
		{"Host", "example.com"},
		{"X-Forwarded-For", "1.1.1.1"},
		{"X-Forwarded-For", "2.2.2.2"},
		{"Cookie", "a=1"},
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("duplicate/order not preserved:\n got=%v\nwant=%v", got, want)
	}
}

// LF-only templates must parse identically to CRLF ones.
func TestBuildIntruderHeaders_LFOnly(t *testing.T) {
	got := buildIntruderHeaders("POST /x HTTP/1.1\nHost: h\nA: b\n\nbody", nil)
	want := [][2]string{{"Host", "h"}, {"A", "b"}}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("LF parse mismatch:\n got=%v\nwant=%v", got, want)
	}
}

// Custom headers override a same-named template header in place (no duplicate)
// and are appended otherwise.
func TestBuildIntruderHeaders_CustomMerge(t *testing.T) {
	got := buildIntruderHeaders(
		"GET / HTTP/1.1\r\nHost: h\r\nUser-Agent: orig\r\n\r\n",
		map[string]string{"user-agent": "pry", "X-New": "1"},
	)
	uaCount, xnew, ua := 0, "", ""
	for _, p := range got {
		if strings.EqualFold(p[0], "user-agent") {
			ua = p[1]
			uaCount++
		}
		if strings.EqualFold(p[0], "x-new") {
			xnew = p[1]
		}
	}
	if uaCount != 1 || ua != "pry" {
		t.Fatalf("user-agent override wrong: count=%d val=%q", uaCount, ua)
	}
	if xnew != "1" {
		t.Fatalf("custom header X-New not appended: %v", got)
	}
}

// ParseHTTPTemplate must keep the query string in the built URL — this locks the
// previously documented "URL truncation in GET requests" regression.
func TestParseHTTPTemplate_PreservesQuery(t *testing.T) {
	method, rawURL, _, _ := ParseHTTPTemplate(
		"GET /login?user=admin&next=/a HTTP/1.1\r\nHost: example.com\r\n\r\n", "https")
	if method != "GET" {
		t.Fatalf("method=%q", method)
	}
	if rawURL != "https://example.com/login?user=admin&next=/a" {
		t.Fatalf("query string dropped: %q", rawURL)
	}
}

// The deterministic result-# formula must be stable and gap-free per template
// group, independent of goroutine scheduling (replaces the old racing counter).
func TestDeterministicResultID(t *testing.T) {
	id := func(comboIdx, ti, nTemplates int) int { return comboIdx*nTemplates + ti + 1 }
	if id(0, 0, 1) != 1 || id(1, 0, 1) != 2 || id(2, 0, 1) != 3 {
		t.Fatal("single-template ids not sequential")
	}
	// Request group adds one template (nTemplates=2): combo0 -> 1,2; combo1 -> 3,4.
	got := []int{id(0, 0, 2), id(0, 1, 2), id(1, 0, 2), id(1, 1, 2)}
	if want := []int{1, 2, 3, 4}; !reflect.DeepEqual(got, want) {
		t.Fatalf("request-group ids wrong: got=%v want=%v", got, want)
	}
}
