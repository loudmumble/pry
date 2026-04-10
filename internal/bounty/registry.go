package bounty

import (
	"fmt"
	"sync"
)

// Registry manages registered platform clients and provides access to the
// active platform based on configuration.
type Registry struct {
	mu        sync.RWMutex
	platforms map[string]Platform
	config    Config
}

// NewRegistry creates a platform registry from config.
func NewRegistry(cfg Config) *Registry {
	r := &Registry{
		platforms: make(map[string]Platform),
		config:    cfg,
	}

	// Auto-register enabled platforms
	for name, pc := range cfg.Platforms {
		if !pc.Enabled || pc.APIKey == "" {
			continue
		}
		switch name {
		case "hackerone":
			r.Register(NewHackerOneClient(pc.APIKey, pc.Username))
		case "bugcrowd":
			r.Register(NewBugcrowdClient(pc.APIKey, pc.Email))
		case "hackenproof":
			r.Register(NewHackenproofClient(pc.APIKey))
		}
	}

	return r
}

// Register adds a platform client.
func (r *Registry) Register(p Platform) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.platforms[p.Name()] = p
}

// Get returns a platform client by name.
func (r *Registry) Get(name string) (Platform, error) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	p, ok := r.platforms[name]
	if !ok {
		return nil, fmt.Errorf("platform %q not registered (check API key in ~/.pry/bounty.json)", name)
	}
	return p, nil
}

// Default returns the default platform client.
func (r *Registry) Default() (Platform, error) {
	return r.Get(r.config.DefaultPlatform)
}

// List returns all registered platform names.
func (r *Registry) List() []string {
	r.mu.RLock()
	defer r.mu.RUnlock()
	names := make([]string, 0, len(r.platforms))
	for name := range r.platforms {
		names = append(names, name)
	}
	return names
}

// Config returns the current configuration.
func (r *Registry) Config() Config { return r.config }
