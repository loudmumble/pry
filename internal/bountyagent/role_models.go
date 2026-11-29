package bountyagent

import (
	"context"
	"fmt"

	"github.com/loudmumble/pry/internal/ai"
)

// roleRefs lists the agent's roles in the order they are resolved. The
// orchestrator comes first so the critique can be given another family.
func (c *Config) roleRefs() []struct {
	name string
	rc   *RoleConfig
} {
	return []struct {
		name string
		rc   *RoleConfig
	}{
		{ai.RoleOrchestrator, &c.Roles.Orchestrator},
		{ai.RoleCoder, &c.Roles.Coder},
		{ai.RoleOracle, &c.Roles.Oracle},
		{ai.RoleSecurity, &c.Roles.Security},
		{ai.RoleCritique, &c.Roles.Critique},
	}
}

// prepareRoles settles the provider and concrete model of every role before
// the hunt starts, and reports them:
//   - an empty provider means the active provider from AI settings;
//   - a role with a base_url, or a provider that is only defined in
//     bounty_providers.json, gets its own client for that endpoint;
//   - "auto" models become the best model the provider offers for the role,
//     with the critique taken from a different family than the orchestrator
//     where possible;
//   - an explicit model the provider no longer offers is replaced by the best
//     available one.
func (a *BountyAgent) prepareRoles(ctx context.Context, emit func(HuntStatus, string)) {
	if a.aiRegistry == nil {
		return
	}
	active := a.aiRegistry.Config().ActiveProvider
	orchestratorModel := ""
	for _, r := range a.config.roleRefs() {
		rc := r.rc
		if rc.Provider == "" {
			rc.Provider = active
		}
		if name, err := a.endpointProvider(r.name, *rc); err != nil {
			emit(StatusRecon, fmt.Sprintf("Model %s: %v", r.name, err))
		} else if name != "" {
			rc.Provider = name
		}
		if a.aiRegistry.Get(rc.Provider) == nil {
			emit(StatusRecon, fmt.Sprintf("Model %s: provider %q is not configured (AI settings or bounty endpoints) — this role is skipped", r.name, rc.Provider))
			continue
		}

		auto, _ := ai.ParseAutoModel(rc.Model)
		var model string
		var err error
		if auto && r.name == ai.RoleCritique && orchestratorModel != "" {
			model, err = a.aiRegistry.PickModelAvoiding(ctx, rc.Provider, ai.RoleCritique, orchestratorModel)
		} else {
			want := rc.Model
			if auto {
				want = ai.AutoModelFor(r.name)
			}
			model, err = a.aiRegistry.ResolveModel(ctx, rc.Provider, want)
		}
		if err != nil {
			emit(StatusRecon, fmt.Sprintf("Model %s: %v", r.name, err))
			continue
		}
		note := ""
		switch {
		case auto:
			note = " (auto)"
		case model != rc.Model:
			note = fmt.Sprintf(" (%s is not offered by %s)", rc.Model, rc.Provider)
		}
		rc.Model = model
		if r.name == ai.RoleOrchestrator {
			orchestratorModel = model
		}
		emit(StatusRecon, fmt.Sprintf("Model %s: %s / %s%s", r.name, rc.Provider, model, note))
	}
}

// endpointProvider registers a client for a role that names its own endpoint
// and returns the registry name to use, or "" when the role uses a provider
// from AI settings as it is.
func (a *BountyAgent) endpointProvider(role string, rc RoleConfig) (string, error) {
	var ep ProviderEndpoint
	hasEP := false
	if a.providers != nil {
		ep, hasEP = a.providers.Endpoints[rc.Provider]
	}
	if rc.BaseURL == "" {
		if a.aiRegistry.Get(rc.Provider) != nil || !hasEP || !ep.Enabled {
			return "", nil
		}
	}

	typ := string(ep.Type)
	token := ep.APIToken
	if pc, ok := a.aiRegistry.Config().Providers[rc.Provider]; ok {
		if typ == "" {
			typ = pc.Type
		}
		if token == "" {
			token = pc.APIKey
		}
	}
	if typ == "" {
		typ = rc.Provider
	}
	base := rc.BaseURL
	if base == "" {
		base = ep.BaseURL
	}

	name := "bounty:" + role
	var p ai.Provider
	switch typ {
	case string(ProviderOllama):
		p = ai.NewOllamaProvider(base, token)
	case string(ProviderLlamaCpp):
		p = ai.NewLlamaCppProvider(base, token)
	case string(ProviderOpenAI), "google", "gemini", "lmstudio", "vllm":
		p = ai.NewOpenAIProvider(name, base, token)
	case "anthropic":
		p = ai.NewAnthropicProvider(base, token)
	default:
		return "", fmt.Errorf("endpoint %q has unknown type %q (use ollama, llama.cpp or openai)", rc.Provider, typ)
	}
	a.aiRegistry.Register(name, p)
	return name, nil
}

// ResolveRoles settles the roles as a hunt would and returns the report
// lines, without starting a hunt.
func (a *BountyAgent) ResolveRoles(ctx context.Context) []string {
	var lines []string
	a.prepareRoles(ctx, func(_ HuntStatus, msg string) { lines = append(lines, msg) })
	return lines
}
