package extensions

import (
	"io/fs"
	"strings"
	"testing"
)

// TestModifierLifecycle verifies that request modifiers are properly tracked
// per-extension and filtered by enabled state. Validates the fix for the
// modifier lifecycle leak bug (disabled extensions' modifiers should be skipped).
func TestModifierLifecycle(t *testing.T) {
	api := NewExtensionAPI()

	// Register modifiers for two fake extensions
	called := map[string]int{}
	api.RegisterRequestModifier("ext-a", func(data []byte) []byte {
		called["ext-a"]++
		return data
	})
	api.RegisterRequestModifier("ext-b", func(data []byte) []byte {
		called["ext-b"]++
		return data
	})

	// Both enabled — both should be returned
	enabled := map[string]bool{"ext-a": true, "ext-b": true}
	mods := api.RequestModifiersForEnabled(enabled)
	if len(mods) != 2 {
		t.Fatalf("expected 2 modifiers, got %d", len(mods))
	}

	// Disable ext-b — only ext-a should be returned
	enabled["ext-b"] = false
	mods = api.RequestModifiersForEnabled(enabled)
	if len(mods) != 1 {
		t.Fatalf("expected 1 modifier after disabling ext-b, got %d", len(mods))
	}
	for _, fn := range mods {
		fn(nil)
	}
	if called["ext-b"] != 0 {
		t.Error("ext-b modifier should not have been called when disabled")
	}
	if called["ext-a"] != 1 {
		t.Errorf("ext-a modifier should have been called once, got %d", called["ext-a"])
	}

	// Remove ext-a entirely (unload)
	api.RemoveModifiers("ext-a")
	mods = api.RequestModifiersForEnabled(map[string]bool{"ext-a": true, "ext-b": true})
	if len(mods) != 1 {
		t.Fatalf("expected 1 modifier after removing ext-a, got %d", len(mods))
	}
}

// TestProfileApplication verifies that ApplyProfile enables/disables the correct extensions.
func TestProfileApplication(t *testing.T) {
	reg := NewRegistry()
	if err := reg.LoadDefaults(); err != nil {
		t.Fatalf("load defaults: %v", err)
	}

	profiles := reg.GetProfiles()
	if len(profiles) == 0 {
		t.Fatal("no profiles returned")
	}

	// Apply "minimal" profile — should enable only security_headers.js and param_classifier.js
	var minimal ExtensionProfile
	for _, p := range profiles {
		if p.ID == "minimal" {
			minimal = p
			break
		}
	}
	if minimal.ID == "" {
		t.Fatal("minimal profile not found")
	}

	reg.ApplyProfile(minimal)

	enabledCount := 0
	for _, ext := range reg.List() {
		if ext.Enabled {
			enabledCount++
			// Should be one of the minimal profile extensions
			if ext.ID != "security_headers.js" && ext.ID != "param_classifier.js" {
				t.Errorf("unexpected extension enabled in minimal profile: %s", ext.ID)
			}
		}
	}
	if enabledCount != 2 {
		t.Errorf("expected 2 enabled extensions in minimal profile, got %d", enabledCount)
	}

	// Apply "full-scan" (nil extensions) — all should be enabled
	var fullScan ExtensionProfile
	for _, p := range profiles {
		if p.ID == "full-scan" {
			fullScan = p
			break
		}
	}
	reg.ApplyProfile(fullScan)
	for _, ext := range reg.List() {
		if !ext.Enabled {
			t.Errorf("extension %s should be enabled in full-scan profile", ext.ID)
		}
	}
}

// TestScannerCheckExecution loads param_classifier.js and verifies it detects
// HUNT-style suspicious parameter names in a synthetic request.
func TestScannerCheckExecution(t *testing.T) {
	api := NewExtensionAPI()
	src, err := fs.ReadFile(DefaultExtensions, "defaults/param_classifier.js")
	if err != nil {
		t.Fatalf("read param_classifier.js: %v", err)
	}
	ext, err := LoadExtensionFromSource("param_classifier.js", src, api)
	if err != nil {
		t.Fatalf("load: %v", err)
	}

	// URL with 'redirect' param — should trigger open redirect classification
	req := RequestInfo{Method: "GET", URL: "https://example.com/login?redirect=http://evil.com", Host: "example.com", Path: "/login"}
	resp := ResponseInfo{
		Status:  200,
		Headers: map[string]string{"Content-Type": "text/html"},
		Body:    "<html></html>",
	}

	issues := ext.CallScannerChecks(req, resp)
	if len(issues) == 0 {
		t.Error("expected at least one finding for HUNT-style parameter classification, got 0")
	}
}

// TestContextMenuHandlerDispatch invokes a context menu handler on a loaded
// extension and verifies it produces output without error.
func TestContextMenuHandlerDispatch(t *testing.T) {
	api := NewExtensionAPI()
	src, err := fs.ReadFile(DefaultExtensions, "defaults/403_bypasser.js")
	if err != nil {
		t.Fatalf("read 403_bypasser.js: %v", err)
	}
	ext, err := LoadExtensionFromSource("403_bypasser.js", src, api)
	if err != nil {
		t.Fatalf("load: %v", err)
	}

	if len(ext.ContextMenuItems) == 0 {
		t.Fatal("expected context menu items")
	}

	// InvokeContextMenuAction requires a registered handler — pick the first action
	action := ext.ContextMenuItems[0].Action
	requestData := map[string]interface{}{
		"url":    "https://httpbin.org/status/403",
		"method": "GET",
	}

	// Just verify it doesn't panic — the actual HTTP calls will fail since
	// httpbin isn't reachable in test, but the handler should handle errors gracefully.
	reg := NewRegistry()
	reg.LoadDefaults()
	_, err = reg.InvokeContextMenuAction("403_bypasser.js", action, "https://httpbin.org/status/403", requestData)
	// err is nil if the handler runs without JS errors, even if HTTP calls fail
	if err != nil {
		t.Errorf("context menu handler returned error: %v", err)
	}
}

// TestCollaboratorPayloadHelper verifies that the generateCollaboratorPayload
// JS helper calls through to the Go API callback.
func TestCollaboratorPayloadHelper(t *testing.T) {
	api := NewExtensionAPI()
	api.CollaboratorPayload = func(protocol string) (string, error) {
		return "test-oob-" + protocol + ".example.com", nil
	}

	// Load a minimal extension that calls the helper
	src := []byte(`
		registerExtenderCallbacks({ extensionName: "OOB Test" });
		var payload = helpers.generateCollaboratorPayload("dns");
		if (payload !== "test-oob-dns.example.com") {
			throw new Error("expected 'test-oob-dns.example.com', got '" + payload + "'");
		}
		callbacks.printOutput("OOB payload: " + payload);
	`)

	ext, err := LoadExtensionFromSource("oob_test.js", src, api)
	if err != nil {
		t.Fatalf("load oob test extension: %v", err)
	}
	if ext.HasErrors {
		t.Error("extension loaded with errors")
	}

	outputs := api.DrainOutputs()
	found := false
	for _, o := range outputs {
		if strings.Contains(o.Message, "test-oob-dns.example.com") {
			found = true
		}
	}
	if !found {
		t.Error("expected output containing OOB payload, not found")
	}
}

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
