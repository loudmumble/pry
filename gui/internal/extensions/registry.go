package extensions

import (
	"fmt"
	"os"
	"path/filepath"
	"sync"
)

// ExtensionRegistry manages loaded extensions and routes events.
type ExtensionRegistry struct {
	mu         sync.RWMutex
	extensions map[string]*Extension
	api        *ExtensionAPI
}

// NewRegistry creates a new extension registry.
func NewRegistry() *ExtensionRegistry {
	return &ExtensionRegistry{
		extensions: make(map[string]*Extension),
		api:        NewExtensionAPI(),
	}
}

// LoadFromDir loads all .js extensions from a directory.
func (r *ExtensionRegistry) LoadFromDir(dir string) error {
	if err := os.MkdirAll(dir, 0755); err != nil {
		return fmt.Errorf("create extensions dir: %w", err)
	}

	entries, err := os.ReadDir(dir)
	if err != nil {
		return fmt.Errorf("read extensions dir: %w", err)
	}

	for _, entry := range entries {
		if entry.IsDir() || filepath.Ext(entry.Name()) != ".js" {
			continue
		}
		path := filepath.Join(dir, entry.Name())
		ext, err := LoadExtension(path, r.api)
		if err != nil {
			r.api.AddOutput(fmt.Sprintf("Failed to load extension %s: %v", entry.Name(), err), "error")
			if ext != nil {
				r.mu.Lock()
				r.extensions[ext.ID] = ext
				r.mu.Unlock()
			}
			continue
		}
		r.mu.Lock()
		r.extensions[ext.ID] = ext
		r.mu.Unlock()
	}
	return nil
}

// Load loads a single extension from a file path.
func (r *ExtensionRegistry) Load(path string) error {
	ext, err := LoadExtension(path, r.api)
	if err != nil {
		if ext != nil {
			r.mu.Lock()
			r.extensions[ext.ID] = ext
			r.mu.Unlock()
		}
		return err
	}
	r.mu.Lock()
	r.extensions[ext.ID] = ext
	r.mu.Unlock()
	return nil
}

// Unload removes an extension by ID.
func (r *ExtensionRegistry) Unload(id string) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if _, ok := r.extensions[id]; !ok {
		return fmt.Errorf("extension %s not found", id)
	}
	delete(r.extensions, id)
	return nil
}

// Toggle enables or disables an extension.
func (r *ExtensionRegistry) Toggle(id string, enabled bool) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	ext, ok := r.extensions[id]
	if !ok {
		return fmt.Errorf("extension %s not found", id)
	}
	ext.Enabled = enabled
	return nil
}

// List returns info about all loaded extensions.
func (r *ExtensionRegistry) List() []*Extension {
	r.mu.RLock()
	defer r.mu.RUnlock()
	result := make([]*Extension, 0, len(r.extensions))
	for _, ext := range r.extensions {
		result = append(result, ext)
	}
	return result
}

// Get returns a specific extension by ID.
func (r *ExtensionRegistry) Get(id string) *Extension {
	r.mu.RLock()
	defer r.mu.RUnlock()
	return r.extensions[id]
}

// NotifyProxyListeners calls all proxy listeners across all enabled extensions.
func (r *ExtensionRegistry) NotifyProxyListeners(req RequestInfo, resp ResponseInfo) []Issue {
	r.mu.RLock()
	defer r.mu.RUnlock()

	var allIssues []Issue
	for _, ext := range r.extensions {
		if !ext.Enabled {
			continue
		}
		issues := ext.CallProxyListeners(req, resp)
		allIssues = append(allIssues, issues...)
	}
	return allIssues
}

// RunPassiveScanChecks runs passive scanner checks from all enabled extensions.
func (r *ExtensionRegistry) RunPassiveScanChecks(req RequestInfo, resp ResponseInfo) []Issue {
	r.mu.RLock()
	defer r.mu.RUnlock()

	var allIssues []Issue
	for _, ext := range r.extensions {
		if !ext.Enabled {
			continue
		}
		issues := ext.CallScannerChecks(req, resp)
		allIssues = append(allIssues, issues...)
	}
	return allIssues
}

// DrainOutputs returns all pending output from extensions.
func (r *ExtensionRegistry) DrainOutputs() []OutputEntry {
	return r.api.DrainOutputs()
}
