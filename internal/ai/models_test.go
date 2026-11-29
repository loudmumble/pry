package ai

import "testing"

func TestParseModelVersionsAndSizes(t *testing.T) {
	cases := []struct {
		name    string
		version float64
		params  float64
		family  string
	}{
		{"claude-opus-4-5-20251101", 4.5, 0, "claude"},
		{"claude-3-5-sonnet-20241022", 3.5, 0, "claude"},
		{"claude-sonnet-4-20250514", 4, 0, "claude"},
		{"gpt-4o-mini", 4, 0, "gpt"},
		{"gpt-4.1-2025-04-14", 4.1, 0, "gpt"},
		{"o3", 3, 0, "gpt"},
		{"models/gemini-2.5-pro", 2.5, 0, "gemini"},
		{"qwen3.5:35b", 3.5, 35, "qwen"},
		{"qwen3-coder:30b-a3b-q4_K_M", 3, 30, "qwen"},
		{"llama3.3:70b", 3.3, 70, "llama"},
		{"mistral-small3.2:24b", 3.2, 24, "mistral"},
		{"devstral:latest", 0, 0, "mistral"},
		{"meta-llama/Llama-3.3-70B-Instruct", 3.3, 70, "llama"},
		{"mixtral:8x7b", 0, 56, "mistral"},
		{"gpt-3.5-turbo-0125", 3.5, 0, "gpt"},
		{"Qwen/Qwen3-235B-A22B-Instruct-2507", 3, 235, "qwen"},
	}
	for _, c := range cases {
		got := ParseModel(c.name)
		if got.Version != c.version || got.Params != c.params || got.Family != c.family {
			t.Errorf("%s: version %v params %v family %q; want %v %v %q",
				c.name, got.Version, got.Params, got.Family, c.version, c.params, c.family)
		}
	}
	if d := ParseModel("Qwen/Qwen3-235B-A22B-Instruct-2507").Date; d != 20250700 {
		t.Errorf("yymm date = %d", d)
	}
	if ParseModel("gemini-2.5-flash").Tier != 0 || ParseModel("gemini-2.5-pro").Tier != 1 {
		t.Error("gemini tiers")
	}
	if ParseModel("minimax-m2").Tier != 0.5 {
		t.Error("minimax is not a mini model")
	}
}

func TestIsChatModel(t *testing.T) {
	for _, n := range []string{"text-embedding-3-large", "whisper-1", "tts-1-hd", "dall-e-3", "gpt-image-1",
		"omni-moderation-latest", "gpt-4o-realtime-preview", "nomic-embed-text:latest", "gpt-5-codex",
		"o3-pro", "gpt-4o-transcribe", "llama-guard3:8b", "models/imagen-4.0-generate-001"} {
		if IsChatModel(n) {
			t.Errorf("%s should not be offered for chat", n)
		}
	}
	for _, n := range []string{"gpt-5", "claude-haiku-4-5", "qwen3:8b", "deepseek-r1:32b", "models/gemini-2.5-pro"} {
		if !IsChatModel(n) {
			t.Errorf("%s should be a chat model", n)
		}
	}
}

func TestRankCloudLists(t *testing.T) {
	anthropic := []string{"claude-3-haiku-20240307", "claude-3-5-sonnet-20241022", "claude-opus-4-1-20250805",
		"claude-sonnet-4-5-20250929", "claude-haiku-4-5-20251001", "claude-opus-4-5-20251101", "claude-sonnet-4-20250514"}
	if got := PickModel(anthropic, RoleOrchestrator); got != "claude-opus-4-5-20251101" {
		t.Errorf("anthropic orchestrator = %s", got)
	}
	if got := PickModel(anthropic, RoleOracle); got != "claude-haiku-4-5-20251001" {
		t.Errorf("anthropic oracle = %s", got)
	}

	openai := []string{"gpt-4o", "gpt-4o-mini", "gpt-4.1", "gpt-5", "gpt-5-mini", "gpt-5-nano", "text-embedding-3-small",
		"gpt-5-codex", "o3", "o4-mini", "dall-e-3", "gpt-5.1"}
	if got := PickModel(openai, RoleChat); got != "gpt-5.1" {
		t.Errorf("openai chat = %s", got)
	}
	if got := PickModel(openai, RoleOracle); got != "gpt-5-mini" {
		t.Errorf("openai oracle = %s", got)
	}

	gemini := []string{"models/gemini-2.0-flash", "models/gemini-2.5-flash", "models/gemini-2.5-pro",
		"models/gemini-2.5-flash-lite", "models/text-embedding-004", "models/gemini-3-pro-preview"}
	if got := PickModel(gemini, RoleChat); got != "models/gemini-3-pro-preview" {
		t.Errorf("gemini chat = %s", got)
	}
	if got := PickModel(gemini, RoleOracle); got != "models/gemini-2.5-flash" {
		t.Errorf("gemini oracle = %s", got)
	}
}

func TestRankLocalList(t *testing.T) {
	ollama := []string{"qwen3:8b", "qwen3-coder:30b", "llama3.3:70b", "mistral-small3.2:24b",
		"nomic-embed-text:latest", "gemma3:4b", "qwen3.5:35b"}
	if got := PickModel(ollama, RoleOrchestrator); got != "llama3.3:70b" {
		t.Errorf("local orchestrator = %s", got)
	}
	if got := PickModel(ollama, RoleCoder); got != "qwen3-coder:30b" {
		t.Errorf("local coder = %s", got)
	}
	oracle := PickModel(ollama, RoleOracle)
	if p := ParseModel(oracle).Params; p > 14 {
		t.Errorf("local oracle %s is too large for fast decisions", oracle)
	}
	if got := PickModel(ollama, RoleCritique, "llama3.3:70b"); ModelFamily(got) == "llama" {
		t.Errorf("critique %s shares the orchestrator's family", got)
	}
	if got := PickModel([]string{"nomic-embed-text"}, RoleChat); got != "" {
		t.Errorf("embedding-only server picked %q", got)
	}
}

func TestMatchModelSpellings(t *testing.T) {
	avail := []string{"qwen3:latest", "models/gemini-2.5-pro", "claude-sonnet-4-5-20250929"}
	for _, w := range []string{"qwen3", "qwen3:latest", "gemini-2.5-pro", "models/gemini-2.5-pro", "claude-sonnet-4-5"} {
		if !MatchModel(avail, w) {
			t.Errorf("%s should match", w)
		}
	}
	for _, w := range []string{"qwen3-coder", "claude-sonnet-4", "gpt-4o", ""} {
		if MatchModel(avail, w) {
			t.Errorf("%s should not match", w)
		}
	}
}

func TestParseAutoModel(t *testing.T) {
	if ok, r := ParseAutoModel(""); !ok || r != "" {
		t.Error("empty is auto")
	}
	if ok, r := ParseAutoModel("auto:coder"); !ok || r != RoleCoder {
		t.Error("auto:coder")
	}
	if ok, _ := ParseAutoModel("gpt-5"); ok {
		t.Error("explicit model is not auto")
	}
	if AutoModelFor(RoleOracle) != "auto:oracle" || AutoModelFor("") != "auto" {
		t.Error("AutoModelFor")
	}
}
