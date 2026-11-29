package ai

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net/http"
	"strings"
	"sync"
	"time"
)

// How long a provider's model list is reused before it is fetched again.
const (
	modelListTTL      = 10 * time.Minute
	modelListErrorTTL = 30 * time.Second
	modelListTimeout  = 15 * time.Second
)

// resolvingProvider wraps every provider in the registry. It turns an "auto"
// (or empty) model into the best model the provider currently offers, and
// replaces a configured model the provider no longer offers, so a stale name
// in a saved configuration does not break chat, agents or bounty hunts.
type resolvingProvider struct {
	inner    Provider
	registry *Registry
	name     string

	mu      sync.Mutex
	models  []string
	err     error
	fetched time.Time
}

func (p *resolvingProvider) Name() string { return p.inner.Name() }

// ListModels always asks the provider, and refreshes the cached list.
func (p *resolvingProvider) ListModels(ctx context.Context) ([]string, error) {
	models, err := p.inner.ListModels(ctx)
	p.mu.Lock()
	p.models, p.err, p.fetched = models, err, time.Now()
	p.mu.Unlock()
	return models, err
}

// cachedModels returns the provider's models, fetching them when the cached
// list is missing or old.
func (p *resolvingProvider) cachedModels(ctx context.Context) ([]string, error) {
	p.mu.Lock()
	ttl := modelListTTL
	if p.err != nil {
		ttl = modelListErrorTTL
	}
	if !p.fetched.IsZero() && time.Since(p.fetched) < ttl {
		models, err := p.models, p.err
		p.mu.Unlock()
		return models, err
	}
	p.mu.Unlock()
	lctx, cancel := context.WithTimeout(ctx, modelListTimeout)
	defer cancel()
	return p.ListModels(lctx)
}

// Resolve returns the model to send for a request that asked for model.
func (p *resolvingProvider) Resolve(ctx context.Context, model string) (string, error) {
	auto, role := ParseAutoModel(model)
	if auto && model == "" && p.registry != nil {
		// No model given: use this provider's configured default, which may
		// itself be "auto".
		if pc, ok := p.registry.Config().Providers[p.name]; ok && pc.Model != "" {
			model = pc.Model
			auto, role = ParseAutoModel(model)
		}
	}
	if !auto {
		if !p.listIsComplete() {
			// OpenAI-compatible servers may serve names they do not list
			// (Azure deployments, LM Studio just-in-time loading, routers).
			return model, nil
		}
		models, err := p.cachedModels(ctx)
		if err != nil || len(models) == 0 || MatchModel(models, model) {
			// Use the name as given when the list cannot be read: the
			// provider may still accept it.
			return model, nil
		}
		best := PickModel(models, RoleChat)
		if best == "" {
			return model, nil
		}
		log.Printf("ai: %s does not offer model %q; using %q", p.name, model, best)
		return best, nil
	}
	models, err := p.cachedModels(ctx)
	if err != nil {
		return "", fmt.Errorf("%s: cannot pick a model automatically, the model list is unavailable: %w", p.name, err)
	}
	best := PickModel(models, role)
	if best == "" {
		return "", fmt.Errorf("%s offers no chat models — pull or load one, or set a model name in AI settings", p.name)
	}
	return best, nil
}

// CompleteModelLister is implemented by providers whose model list names
// every model they serve (Ollama, llama.cpp, Anthropic). For those, a
// configured model missing from the list is really gone — not pulled,
// unloaded or retired — and is replaced by the best available one.
type CompleteModelLister interface {
	ModelListIsComplete() bool
}

func (p *resolvingProvider) listIsComplete() bool {
	c, ok := p.inner.(CompleteModelLister)
	return ok && c.ModelListIsComplete()
}

func (p *resolvingProvider) Chat(ctx context.Context, messages []Message, model string, onChunk func(StreamChunk)) error {
	m, err := p.Resolve(ctx, model)
	if err != nil {
		return err
	}
	return p.inner.Chat(ctx, messages, m, onChunk)
}

func (p *resolvingProvider) SupportsTools() bool {
	tcp, ok := p.inner.(ToolCapableProvider)
	return ok && tcp.SupportsTools()
}

func (p *resolvingProvider) ChatWithTools(ctx context.Context, messages []Message, model string, tools []ToolDef, toolResults []ToolResult, onText func(string)) (ChatWithToolsResponse, error) {
	tcp, ok := p.inner.(ToolCapableProvider)
	if !ok {
		return ChatWithToolsResponse{}, fmt.Errorf("%s does not support native tool calls", p.name)
	}
	m, err := p.Resolve(ctx, model)
	if err != nil {
		return ChatWithToolsResponse{}, err
	}
	return tcp.ChatWithTools(ctx, messages, m, tools, toolResults, onText)
}

var _ ToolCapableProvider = (*resolvingProvider)(nil)

// Unwrap returns the provider implementation behind a registry entry.
func Unwrap(p Provider) Provider {
	if rp, ok := p.(*resolvingProvider); ok {
		return rp.inner
	}
	return p
}

// ResolveModel returns the concrete model that a request on providerName
// asking for model would use, without sending anything.
func (r *Registry) ResolveModel(ctx context.Context, providerName, model string) (string, error) {
	p := r.Get(providerName)
	if p == nil {
		return "", fmt.Errorf("provider %q is not configured", providerName)
	}
	if rp, ok := p.(*resolvingProvider); ok {
		return rp.Resolve(ctx, model)
	}
	return model, nil
}

// ChatModels returns the chat-capable models providerName offers, best first
// for role. refresh asks the provider again instead of using the cached list.
func (r *Registry) ChatModels(ctx context.Context, providerName, role string, refresh bool) ([]string, error) {
	p := r.Get(providerName)
	if p == nil {
		return nil, fmt.Errorf("provider %q is not configured — check AI settings", providerName)
	}
	var models []string
	var err error
	if rp, ok := p.(*resolvingProvider); ok && !refresh {
		models, err = rp.cachedModels(ctx)
	} else {
		models, err = p.ListModels(ctx)
	}
	if err != nil {
		return nil, err
	}
	return RankModels(models, role), nil
}

// PickModelAvoiding resolves an automatic model for role on providerName,
// preferring a model outside the families of avoid.
func (r *Registry) PickModelAvoiding(ctx context.Context, providerName, role string, avoid ...string) (string, error) {
	p := r.Get(providerName)
	if p == nil {
		return "", fmt.Errorf("provider %q is not configured", providerName)
	}
	var models []string
	var err error
	if rp, ok := p.(*resolvingProvider); ok {
		models, err = rp.cachedModels(ctx)
	} else {
		models, err = p.ListModels(ctx)
	}
	if err != nil {
		return "", err
	}
	best := PickModel(models, role, avoid...)
	if best == "" {
		return "", fmt.Errorf("%s offers no chat models", providerName)
	}
	return best, nil
}

// decodeModelList reads a model-list response, turning an HTTP error status
// into an error that names it (a wrong key or URL used to decode as an empty
// list and look like a server with no models).
func decodeModelList(resp *http.Response, out interface{}) error {
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 512))
		msg := strings.TrimSpace(string(body))
		if msg != "" {
			return fmt.Errorf("model list: HTTP %d: %s", resp.StatusCode, msg)
		}
		return fmt.Errorf("model list: HTTP %d", resp.StatusCode)
	}
	if err := json.NewDecoder(resp.Body).Decode(out); err != nil {
		return fmt.Errorf("model list: unexpected response: %w", err)
	}
	return nil
}
