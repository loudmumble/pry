package ai

import "testing"

func TestInitProvidersTypesAndRemoval(t *testing.T) {
	r := NewRegistry()
	r.SetConfig(Config{Providers: map[string]ProviderConfig{
		"local":  {Type: "ollama", BaseURL: "http://127.0.0.1:11434"},
		"gem":    {Type: "google", APIKey: "k"},
		"broken": {Type: "no-such-type"},
	}})
	r.InitProviders()
	if r.Get("local") == nil {
		t.Error("ollama provider not registered")
	}
	gem, ok := Unwrap(r.Get("gem")).(*OpenAIProvider)
	if !ok {
		t.Fatalf("google provider should use the OpenAI-compatible client, got %T", r.Get("gem"))
	}
	if gem.baseURL != GeminiOpenAIBaseURL {
		t.Errorf("gemini base URL %q", gem.baseURL)
	}
	if r.Get("broken") != nil {
		t.Error("unknown type registered a provider")
	}

	// A provider registered in code is not touched by configuration changes.
	r.Register("manual", NewOllamaProvider("http://x", ""))
	r.SetConfig(Config{Providers: map[string]ProviderConfig{
		"gem": {Type: "google", APIKey: "k"},
	}})
	r.InitProviders()
	if r.Get("local") != nil {
		t.Error("provider deleted from the configuration is still registered")
	}
	if r.Get("manual") == nil {
		t.Error("provider registered in code was removed")
	}
}
