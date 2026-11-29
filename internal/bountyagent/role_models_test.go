package bountyagent

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/loudmumble/pry/internal/ai"
)

func ollamaServer(models ...string) *httptest.Server {
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var parts []string
		for _, m := range models {
			parts = append(parts, fmt.Sprintf(`{"name":%q}`, m))
		}
		fmt.Fprintf(w, `{"models":[%s]}`, strings.Join(parts, ","))
	}))
}

func TestPrepareRolesResolvesAutoAndEndpoints(t *testing.T) {
	main := ollamaServer("qwen3:8b", "qwen3-coder:30b", "llama3.3:70b", "mistral-small3.2:24b")
	defer main.Close()
	side := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, `{"data":[{"id":"gemma3-12b"}]}`)
	}))
	defer side.Close()

	reg := ai.NewRegistry()
	reg.SetConfig(ai.Config{ActiveProvider: "local", Providers: map[string]ai.ProviderConfig{
		"local": {Type: "ollama", BaseURL: main.URL, Model: ai.AutoModel},
	}})
	reg.InitProviders()

	roles := DefaultModelRoles()
	roles.Security = RoleConfig{Provider: "local", Model: "qwen2.5:14b"} // no longer pulled
	roles.Oracle = RoleConfig{Provider: "lms", Model: ai.AutoModelFor(ai.RoleOracle)}
	a := &BountyAgent{aiRegistry: reg, config: Config{Roles: roles}, providers: &ProviderEndpointsConfig{
		Endpoints: map[string]ProviderEndpoint{"lms": {Type: ProviderOpenAI, BaseURL: side.URL, Enabled: true}},
	}}
	var log []string
	a.prepareRoles(context.Background(), func(_ HuntStatus, m string) { log = append(log, m) })

	r := a.config.Roles
	if r.Orchestrator.Provider != "local" || r.Orchestrator.Model != "llama3.3:70b" {
		t.Errorf("orchestrator %+v", r.Orchestrator)
	}
	if r.Coder.Model != "qwen3-coder:30b" {
		t.Errorf("coder %+v", r.Coder)
	}
	if r.Oracle.Provider != "bounty:oracle" || r.Oracle.Model != "gemma3-12b" {
		t.Errorf("oracle via endpoint %+v", r.Oracle)
	}
	if r.Security.Model != "llama3.3:70b" {
		t.Errorf("stale security model kept: %+v", r.Security)
	}
	if ai.ModelFamily(r.Critique.Model) == "llama" {
		t.Errorf("critique shares the orchestrator family: %+v", r.Critique)
	}
	if len(log) != 5 {
		t.Errorf("log %v", log)
	}
}

func TestLegacyRoleMigration(t *testing.T) {
	roles := ModelRoles{Orchestrator: RoleConfig{Provider: "ollama", Model: "qwen3.5:35b"}, Coder: RoleConfig{Model: "my-coder"}}
	migrateLegacyRoles(&roles)
	if roles.Orchestrator.Model != "auto:orchestrator" || roles.Coder.Model != "my-coder" || roles.Oracle.Model != "auto:oracle" {
		t.Errorf("%+v", roles)
	}
	for _, p := range DefaultPresets() {
		for _, rc := range []RoleConfig{p.Roles.Orchestrator, p.Roles.Coder, p.Roles.Oracle, p.Roles.Security, p.Roles.Critique} {
			if auto, _ := ai.ParseAutoModel(rc.Model); !auto {
				t.Errorf("preset %s names a fixed model %q", p.ID, rc.Model)
			}
		}
	}
}
