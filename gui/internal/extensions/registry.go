package extensions

import (
	"encoding/json"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"sync"
)

// ExtensionRegistry manages loaded extensions and routes events.
type ExtensionRegistry struct {
	mu         sync.RWMutex
	statePath  string
	extensions map[string]*Extension
	api        *ExtensionAPI
}

// NewRegistry creates a new extension registry.
func (r *ExtensionRegistry) API() *ExtensionAPI {
	return r.api
}

func NewRegistry() *ExtensionRegistry {
	return &ExtensionRegistry{
		extensions: make(map[string]*Extension),
		api:        NewExtensionAPI(),
	}
}

// LoadDefaults loads all built-in extensions from the embedded filesystem.
func (r *ExtensionRegistry) LoadDefaults() error {
	entries, err := fs.ReadDir(DefaultExtensions, "defaults")
	if err != nil {
		return fmt.Errorf("read embedded defaults: %w", err)
	}

	for _, entry := range entries {
		if entry.IsDir() || !strings.HasSuffix(entry.Name(), ".js") {
			continue
		}
		src, err := fs.ReadFile(DefaultExtensions, "defaults/"+entry.Name())
		if err != nil {
			r.api.AddOutput(fmt.Sprintf("Failed to read default extension %s: %v", entry.Name(), err), "error")
			continue
		}
		ext, err := LoadExtensionFromSource(entry.Name(), src, r.api)
		if err != nil {
			r.api.AddOutput(fmt.Sprintf("Failed to load default extension %s: %v", entry.Name(), err), "error")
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

// LoadFromDir loads all .js extensions from a directory.
func (r *ExtensionRegistry) LoadFromDir(dir string) error {
	if err := os.MkdirAll(dir, 0755); err != nil {
		return fmt.Errorf("create extensions dir: %w", err)
	}

	entries, err := os.ReadDir(dir)
	if err != nil {
		return fmt.Errorf("read extensions dir: %w", err)
	}

	// Track base names to warn on duplicates after switching to full-path IDs.
	seenNames := make(map[string]string) // baseName -> first full ID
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
		baseName := filepath.Base(path)
		if prevID, dup := seenNames[baseName]; dup {
			r.api.AddOutput(fmt.Sprintf("Warning: duplicate extension name %q (IDs: %s, %s)", baseName, prevID, ext.ID), "warn")
		} else {
			seenNames[baseName] = ext.ID
		}
		r.mu.Lock()
		r.extensions[ext.ID] = ext
		r.mu.Unlock()
	}
	return nil
}

// Load loads a single extension from a file path.
func (r *ExtensionRegistry) Load(path string) error {
	// Load into a fresh runtime; if an extension with the same ID already exists,
	// remove its prior modifiers before registering/replacing it.
	r.mu.Lock()
	var prevID string
	for id, existing := range r.extensions {
		if existing.Path == path {
			prevID = id
			break
		}
	}
	if prevID != "" {
		r.api.RemoveModifiers(prevID)
	}
	r.mu.Unlock()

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
	if existing, ok := r.extensions[ext.ID]; ok {
		if existing.Builtin && !ext.Builtin {
			ext.Builtin = false
		}
		if prevID != ext.ID {
			// Ensure stale modifiers from prior registration are not duplicated.
			r.api.RemoveModifiers(ext.ID)
			r.mu.Unlock()
			ext2, err2 := LoadExtension(path, r.api)
			if err2 != nil {
				return err2
			}
			ext = ext2
			r.mu.Lock()
		}
	}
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
	r.api.RemoveModifiers(id)
	return nil
}

// Toggle enables or disables an extension.
func (r *ExtensionRegistry) Toggle(id string, enabled bool) error {
	r.mu.Lock()
	ext, ok := r.extensions[id]
	if !ok {
		r.mu.Unlock()
		return fmt.Errorf("extension %s not found", id)
	}
	ext.Enabled = enabled
	// Snapshot state under write lock to avoid TOCTOU with concurrent toggles
	state := make(map[string]bool, len(r.extensions))
	for eid, e := range r.extensions {
		state[eid] = e.Enabled
	}
	r.mu.Unlock()

	if r.statePath != "" {
		data, _ := json.MarshalIndent(state, "", "  ")
		_ = os.WriteFile(r.statePath, data, 0600)
	}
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

// InvokeContextMenuAction dispatches a context menu action to the named extension.
func (r *ExtensionRegistry) InvokeContextMenuAction(extID, action, targetURL string, requestData map[string]interface{}) (interface{}, error) {
	r.mu.RLock()
	ext, ok := r.extensions[extID]
	r.mu.RUnlock()
	if !ok {
		return nil, fmt.Errorf("extension %q not found", extID)
	}
	return ext.InvokeContextMenuAction(action, targetURL, requestData)
}

// DrainOutputs returns all pending output from extensions.
func (r *ExtensionRegistry) DrainOutputs() []OutputEntry {
	return r.api.DrainOutputs()
}

// RestoreState loads the enabled/disabled state from the given file
func (r *ExtensionRegistry) RestoreState(path string) error {
	r.statePath = path
	data, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	var state map[string]bool
	if err := json.Unmarshal(data, &state); err != nil {
		return err
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	for id, enabled := range state {
		if ext, ok := r.extensions[id]; ok {
			ext.Enabled = enabled
		}
	}
	return nil
}

// SaveState writes the current enabled/disabled state to file
func (r *ExtensionRegistry) SaveState() error {
	if r.statePath == "" {
		return nil
	}
	r.mu.RLock()
	state := make(map[string]bool)
	for id, ext := range r.extensions {
		state[id] = ext.Enabled
	}
	r.mu.RUnlock()
	data, _ := json.MarshalIndent(state, "", "  ")
	return os.WriteFile(r.statePath, data, 0600)
}
