package main

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"sort"
	"sync"
	"time"

	"github.com/loudmumble/pry/pkg/ai"
	"github.com/loudmumble/pry/pkg/bountyagent"
)

// AiModelChoices is what a model picker shows for one provider and role.
type AiModelChoices struct {
	// Models are the provider's chat models, best first for the role.
	Models []string `json:"models"`
	// Auto is the model "auto" currently resolves to ("" when none).
	Auto string `json:"auto"`
	// Error explains why the list is empty, when it is.
	Error string `json:"error,omitempty"`
}

// AiModelChoices lists providerName's chat models ranked for role ("" for
// general chat, or orchestrator, coder, oracle, security, critique) and
// what automatic selection would pick. refresh re-reads the provider's list.
func (a *App) AiModelChoices(providerName, role string, refresh bool) AiModelChoices {
	if a.aiRegistry == nil {
		return AiModelChoices{Error: "AI is not initialised"}
	}
	ctx, cancel := context.WithTimeout(a.ctx, 15*time.Second)
	defer cancel()
	reg := a.aiRegistry
	if reg.Get(providerName) == nil {
		// Not in AI settings: it may be a bounty endpoint.
		if adhoc, ok := a.endpointRegistry(providerName, ""); ok {
			reg = adhoc
		}
	}
	models, err := reg.ChatModels(ctx, providerName, role, refresh)
	if err != nil {
		return AiModelChoices{Error: err.Error()}
	}
	out := AiModelChoices{Models: models}
	if len(models) > 0 {
		out.Auto = models[0]
	} else {
		out.Error = providerName + " offers no chat models — pull or load one first"
	}
	return out
}

// AiResolveModel reports which concrete model a request on providerName for
// model ("auto", "auto:<role>", "" or a name) would use right now.
func (a *App) AiResolveModel(providerName, model string) (string, error) {
	if a.aiRegistry == nil {
		return "", fmt.Errorf("AI is not initialised")
	}
	ctx, cancel := context.WithTimeout(a.ctx, 15*time.Second)
	defer cancel()
	return a.aiRegistry.ResolveModel(ctx, providerName, model)
}

// LocalAIServer is a model server found on this machine.
type LocalAIServer struct {
	ID      string   `json:"id"`       // suggested provider name, e.g. "lmstudio"
	Label   string   `json:"label"`    // e.g. "LM Studio"
	Type    string   `json:"type"`     // ollama, llama.cpp or openai
	BaseURL string   `json:"base_url"` // value for the provider's Base URL
	Models  []string `json:"models"`   // chat models it serves, best first
}

// localServerProbes are the default ports of common local model servers.
var localServerProbes = []struct {
	id, label, typ, base, list string
}{
	{"ollama", "Ollama", "ollama", "http://127.0.0.1:11434", "/api/tags"},
	{"llama.cpp", "llama.cpp server", "llama.cpp", "http://127.0.0.1:8080", "/v1/models"},
	{"lmstudio", "LM Studio", "openai", "http://127.0.0.1:1234/v1", "/models"},
	{"vllm", "vLLM", "openai", "http://127.0.0.1:8000/v1", "/models"},
	{"jan", "Jan", "openai", "http://127.0.0.1:1337/v1", "/models"},
	{"textgen", "text-generation-webui", "openai", "http://127.0.0.1:5000/v1", "/models"},
	{"koboldcpp", "KoboldCpp", "openai", "http://127.0.0.1:5001/v1", "/models"},
}

// AiDetectLocalServers looks for model servers listening on their default
// local ports and returns the ones that answer with a model list.
func (a *App) AiDetectLocalServers() []LocalAIServer {
	client := &http.Client{Timeout: 2 * time.Second}
	var mu sync.Mutex
	var wg sync.WaitGroup
	var found []LocalAIServer
	for _, p := range localServerProbes {
		p := p
		wg.Add(1)
		go func() {
			defer wg.Done()
			models, err := probeModelList(client, p.base+p.list, p.typ == "ollama")
			if err != nil {
				return
			}
			mu.Lock()
			found = append(found, LocalAIServer{
				ID: p.id, Label: p.label, Type: p.typ, BaseURL: p.base,
				Models: ai.RankModels(models, ai.RoleChat),
			})
			mu.Unlock()
		}()
	}
	wg.Wait()
	sort.Slice(found, func(i, j int) bool { return found[i].ID < found[j].ID })
	return found
}

func probeModelList(client *http.Client, url string, ollama bool) ([]string, error) {
	resp, err := client.Get(url)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("HTTP %d", resp.StatusCode)
	}
	var body struct {
		Models []struct {
			Name string `json:"name"`
		} `json:"models"`
		Data []struct {
			ID string `json:"id"`
		} `json:"data"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&body); err != nil {
		return nil, err
	}
	var names []string
	if ollama {
		if body.Models == nil {
			return nil, fmt.Errorf("not an Ollama model list")
		}
		for _, m := range body.Models {
			names = append(names, m.Name)
		}
	} else {
		for _, m := range body.Data {
			names = append(names, m.ID)
		}
		if body.Data == nil {
			return nil, fmt.Errorf("not a model list")
		}
	}
	return names, nil
}

// BountyRoleModel is what one bounty role will use.
type BountyRoleModel struct {
	Role       string `json:"role"`
	Provider   string `json:"provider"`   // the provider actually used
	Configured string `json:"configured"` // the model setting ("auto:coder", a name)
	Model      string `json:"model"`      // the model it resolves to now
	Error      string `json:"error,omitempty"`
}

// BountyResolveModelRoles shows, for each bounty role, the provider and the
// concrete model a hunt started now would use.
func (a *App) BountyResolveModelRoles() []BountyRoleModel {
	roles := bountyagent.LoadModelRoles()
	refs := []struct {
		name string
		rc   bountyagent.RoleConfig
	}{
		{ai.RoleOrchestrator, roles.Orchestrator},
		{ai.RoleCoder, roles.Coder},
		{ai.RoleOracle, roles.Oracle},
		{ai.RoleSecurity, roles.Security},
		{ai.RoleCritique, roles.Critique},
	}
	active := ""
	if a.aiRegistry != nil {
		active = a.aiRegistry.Config().ActiveProvider
	}
	ctx, cancel := context.WithTimeout(a.ctx, 20*time.Second)
	defer cancel()

	out := make([]BountyRoleModel, 0, len(refs))
	orchestrator := ""
	for _, r := range refs {
		rm := BountyRoleModel{Role: r.name, Provider: r.rc.Provider, Configured: r.rc.Model}
		if rm.Provider == "" {
			rm.Provider = active
		}
		reg := a.aiRegistry
		if reg != nil && (r.rc.BaseURL != "" || reg.Get(rm.Provider) == nil) {
			// The hunt builds a client for the role's own endpoint; do the same.
			if adhoc, ok := a.endpointRegistry(rm.Provider, r.rc.BaseURL); ok {
				reg = adhoc
			}
		}
		switch {
		case reg == nil:
			rm.Error = "AI is not initialised"
		case reg.Get(rm.Provider) == nil:
			rm.Error = fmt.Sprintf("provider %q is not in AI settings or the enabled bounty endpoints — this role is skipped", rm.Provider)
		default:
			auto, _ := ai.ParseAutoModel(r.rc.Model)
			var err error
			if auto && r.name == ai.RoleCritique && orchestrator != "" {
				rm.Model, err = reg.PickModelAvoiding(ctx, rm.Provider, ai.RoleCritique, orchestrator)
			} else {
				want := r.rc.Model
				if auto {
					want = ai.AutoModelFor(r.name)
				}
				rm.Model, err = reg.ResolveModel(ctx, rm.Provider, want)
			}
			if err != nil {
				rm.Error = err.Error()
			}
		}
		if r.name == ai.RoleOrchestrator {
			orchestrator = rm.Model
		}
		out = append(out, rm)
	}
	return out
}

// endpointRegistry builds a one-provider registry for a bounty endpoint (or a
// role's own base URL), the way a hunt does, so its models can be listed.
func (a *App) endpointRegistry(name, baseURL string) (*ai.Registry, bool) {
	eps := bountyagent.LoadProviderEndpoints().Endpoints
	ep, hasEP := eps[name]
	typ := string(ep.Type)
	token := ep.APIToken
	if a.aiRegistry != nil {
		if pc, ok := a.aiRegistry.Config().Providers[name]; ok {
			if typ == "" {
				typ = pc.Type
			}
			if token == "" {
				token = pc.APIKey
			}
			if baseURL == "" && !hasEP {
				baseURL = pc.BaseURL
			}
		}
	}
	if baseURL == "" {
		if !hasEP || !ep.Enabled {
			return nil, false
		}
		baseURL = ep.BaseURL
	}
	if typ == "" {
		typ = name
	}
	var p ai.Provider
	switch typ {
	case "ollama":
		p = ai.NewOllamaProvider(baseURL, token)
	case "llama.cpp":
		p = ai.NewLlamaCppProvider(baseURL, token)
	case "openai", "google", "gemini", "lmstudio", "vllm":
		p = ai.NewOpenAIProvider(name, baseURL, token)
	default:
		return nil, false
	}
	reg := ai.NewRegistry()
	reg.Register(name, p)
	return reg, true
}
