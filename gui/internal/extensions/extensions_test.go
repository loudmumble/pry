package extensions

import (
	"io/fs"
	"strings"
	"testing"
)

// TestAllDefaultExtensionsLoad verifies every embedded .js extension can be
// loaded by goja without runtime errors. This catches syntax problems,
// undefined variable references, and other JS execution failures.
func TestAllDefaultExtensionsLoad(t *testing.T) {
	entries, err := fs.ReadDir(DefaultExtensions, "defaults")
	if err != nil {
		t.Fatalf("read embedded defaults: %v", err)
	}

	api := NewExtensionAPI()
	var loaded, failed int

	for _, entry := range entries {
		if entry.IsDir() || !strings.HasSuffix(entry.Name(), ".js") {
			continue
		}
		src, err := fs.ReadFile(DefaultExtensions, "defaults/"+entry.Name())
		if err != nil {
			t.Errorf("read %s: %v", entry.Name(), err)
			failed++
			continue
		}
		ext, err := LoadExtensionFromSource(entry.Name(), src, api)
		if err != nil {
			t.Errorf("load %s: %v", entry.Name(), err)
			failed++
			continue
		}
		if ext.HasErrors {
			t.Errorf("extension %s loaded with errors", entry.Name())
			failed++
			continue
		}
		if ext.Name == "" {
			t.Errorf("extension %s has empty name", entry.Name())
		}
		loaded++
	}

	if failed > 0 {
		t.Fatalf("%d/%d extensions failed to load", failed, loaded+failed)
	}
	t.Logf("all %d extensions loaded successfully", loaded)
}

// TestRewrittenExtensionsHaveContextMenuHandlers verifies the 12 rewritten
// extensions register both context menu items AND handlers for those items.
func TestRewrittenExtensionsHaveContextMenuHandlers(t *testing.T) {
	rewrittenExtensions := []string{
		"js_miner.js",
		"link_finder.js",
		"gap_param_discovery.js",
		"sensitive_discoverer.js",
		"graphql_raider.js",
		"cms_scanner.js",
		"retire_scanner.js",
		"retire_extended.js",
		"trufflehog.js",
		"wayback_machine.js",
		"collaborator_everywhere.js",
		"postman_integration.js",
		"api_exporter.js",
	}

	api := NewExtensionAPI()

	for _, name := range rewrittenExtensions {
		src, err := fs.ReadFile(DefaultExtensions, "defaults/"+name)
		if err != nil {
			t.Errorf("read %s: %v", name, err)
			continue
		}
		ext, err := LoadExtensionFromSource(name, src, api)
		if err != nil {
			t.Errorf("load %s: %v", name, err)
			continue
		}

		if len(ext.ContextMenuItems) == 0 {
			t.Errorf("%s: has no context menu items", name)
			continue
		}

		// Every menu item should have a corresponding handler
		for _, item := range ext.ContextMenuItems {
			if _, ok := ext.contextMenuHandlers[item.Action]; !ok {
				t.Errorf("%s: menu item %q (action=%q) has no registered handler",
					name, item.Label, item.Action)
			}
		}

		// Extension should have active scanner capability
		if !ext.Capabilities.HasActiveScanner {
			t.Errorf("%s: expected HasActiveScanner capability", name)
		}

		t.Logf("%s: %d menu items, %d handlers, capabilities=%+v",
			name, len(ext.ContextMenuItems), len(ext.contextMenuHandlers), ext.Capabilities)
	}
}
