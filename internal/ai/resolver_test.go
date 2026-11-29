package ai

import (
	"context"
	"errors"
	"testing"
)

type fakeProvider struct {
	models   []string
	listErr  error
	lists    int
	gotModel string
	partial  bool // list may omit models it serves (OpenAI-compatible)
}

func (f *fakeProvider) Name() string              { return "fake" }
func (f *fakeProvider) ModelListIsComplete() bool { return !f.partial }
func (f *fakeProvider) ListModels(context.Context) ([]string, error) {
	f.lists++
	return f.models, f.listErr
}
func (f *fakeProvider) Chat(_ context.Context, _ []Message, model string, onChunk func(StreamChunk)) error {
	f.gotModel = model
	onChunk(StreamChunk{Done: true})
	return nil
}

func TestRegistryResolvesAutoModels(t *testing.T) {
	r := NewRegistry()
	fp := &fakeProvider{models: []string{"nomic-embed-text", "qwen3:8b", "qwen3-coder:30b", "llama3.3:70b"}}
	r.SetConfig(Config{Providers: map[string]ProviderConfig{"local": {Type: "test", Model: AutoModel}}})
	r.Register("local", fp)
	p := r.Get("local")
	noop := func(StreamChunk) {}

	if err := p.Chat(context.Background(), nil, "", noop); err != nil {
		t.Fatal(err)
	}
	if fp.gotModel != "llama3.3:70b" {
		t.Errorf("auto chat used %q", fp.gotModel)
	}
	if err := p.Chat(context.Background(), nil, "auto:coder", noop); err != nil {
		t.Fatal(err)
	}
	if fp.gotModel != "qwen3-coder:30b" {
		t.Errorf("auto coder used %q", fp.gotModel)
	}
	if fp.lists != 1 {
		t.Errorf("model list fetched %d times, want 1 (cached)", fp.lists)
	}

	// An explicit model the server offers is used as given.
	_ = p.Chat(context.Background(), nil, "qwen3:8b", noop)
	if fp.gotModel != "qwen3:8b" {
		t.Errorf("explicit model replaced with %q", fp.gotModel)
	}
	// A stale name the server no longer offers falls back to the best model.
	_ = p.Chat(context.Background(), nil, "qwen2.5-coder:7b", noop)
	if fp.gotModel != "llama3.3:70b" {
		t.Errorf("stale model resolved to %q", fp.gotModel)
	}

	if m, _ := r.ResolveModel(context.Background(), "local", "auto:oracle"); m != "qwen3:8b" {
		t.Errorf("oracle = %q", m)
	}
	if m, _ := r.PickModelAvoiding(context.Background(), "local", RoleCritique, "llama3.3:70b"); ModelFamily(m) == "llama" {
		t.Errorf("critique avoided nothing: %q", m)
	}
	ranked, err := r.ChatModels(context.Background(), "local", RoleChat, true)
	if err != nil || len(ranked) != 3 || ranked[0] != "llama3.3:70b" {
		t.Errorf("ChatModels = %v, %v", ranked, err)
	}
	if Unwrap(p) != Provider(fp) {
		t.Error("Unwrap")
	}
	if tcp, ok := p.(ToolCapableProvider); !ok || tcp.SupportsTools() {
		t.Error("a provider without native tools must report SupportsTools false")
	}
}

func TestRegistryAutoWithoutModelList(t *testing.T) {
	r := NewRegistry()
	fp := &fakeProvider{listErr: errors.New("connection refused")}
	r.Register("down", fp)
	p := r.Get("down")
	if err := p.Chat(context.Background(), nil, AutoModel, func(StreamChunk) {}); err == nil {
		t.Error("auto with no model list should fail with a clear error")
	}
	// An explicit model is still sent when the list cannot be read.
	if err := p.Chat(context.Background(), nil, "my-model", func(StreamChunk) {}); err != nil || fp.gotModel != "my-model" {
		t.Errorf("explicit model with list down: %v %q", err, fp.gotModel)
	}
}

func TestMigrateLegacyModels(t *testing.T) {
	cfg := Config{Providers: map[string]ProviderConfig{
		"ollama": {Model: "qwen3-coder"},
		"mine":   {Model: "qwen3-coder:30b"},
	}}
	MigrateLegacyModels(&cfg)
	if cfg.Providers["ollama"].Model != AutoModel || cfg.Providers["mine"].Model != "qwen3-coder:30b" {
		t.Errorf("migration: %+v", cfg.Providers)
	}
}

func TestPartialListKeepsExplicitModel(t *testing.T) {
	r := NewRegistry()
	fp := &fakeProvider{models: []string{"gpt-5"}, partial: true}
	r.Register("azure", fp)
	_ = r.Get("azure").Chat(context.Background(), nil, "my-deployment", func(StreamChunk) {})
	if fp.gotModel != "my-deployment" {
		t.Errorf("explicit model on a partial list replaced with %q", fp.gotModel)
	}
}
