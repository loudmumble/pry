package main

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/loudmumble/pry/pkg/ai"
)

func TestAiModelChoices(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/tags" {
			http.NotFound(w, r)
			return
		}
		fmt.Fprint(w, `{"models":[{"name":"nomic-embed-text:latest"},{"name":"qwen3:8b"},{"name":"qwen3-coder:30b"},{"name":"llama3.3:70b"}]}`)
	}))
	defer srv.Close()

	reg := ai.NewRegistry()
	reg.SetConfig(ai.Config{ActiveProvider: "ollama", Providers: map[string]ai.ProviderConfig{
		"ollama": {Type: "ollama", BaseURL: srv.URL, Model: ai.AutoModel},
	}})
	reg.InitProviders()
	app := &App{ctx: context.Background(), aiRegistry: reg}

	c := app.AiModelChoices("ollama", ai.RoleCoder, true)
	if c.Error != "" || c.Auto != "qwen3-coder:30b" || len(c.Models) != 3 {
		t.Fatalf("choices = %+v", c)
	}
	if m, err := app.AiResolveModel("ollama", ""); err != nil || m != "llama3.3:70b" {
		t.Errorf("resolve = %q %v", m, err)
	}
	if c := app.AiModelChoices("missing", "", false); c.Error == "" {
		t.Error("missing provider should report an error")
	}

}

func TestDetectLocalServerProbe(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, `{"object":"list","data":[{"id":"qwen3-30b-a3b"},{"id":"text-embedding-nomic"}]}`)
	}))
	defer srv.Close()
	models, err := probeModelList(http.DefaultClient, srv.URL+"/v1/models", false)
	if err != nil || len(models) != 2 {
		t.Fatalf("probe = %v %v", models, err)
	}
	if _, err := probeModelList(http.DefaultClient, srv.URL+"/api/tags", true); err == nil {
		t.Fatal("an OpenAI-compatible server must not be reported as Ollama")
	}
	other := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { fmt.Fprint(w, `{"hello":1}`) }))
	defer other.Close()
	if _, err := probeModelList(http.DefaultClient, other.URL+"/models", false); err == nil {
		t.Error("a server without a model list is not a model server")
	}
	_ = (&App{}).AiDetectLocalServers() // must not hang or panic with nothing listening
}
