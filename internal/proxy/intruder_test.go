package proxy

import (
	"testing"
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
	if rawURL != "https://example.com/api/test" {
		t.Errorf("expected https://example.com/api/test, got %s", rawURL)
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
