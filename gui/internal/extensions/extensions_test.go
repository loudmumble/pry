package extensions

import (
	"fmt"
	"io/fs"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

// TestModifierLifecycle verifies that request modifiers are properly tracked
// per-extension and filtered by enabled state. Validates the fix for the
// modifier lifecycle leak bug (disabled extensions' modifiers should be skipped).
func TestModifierLifecycle(t *testing.T) {
	api := NewExtensionAPI()

	// Register modifiers for two fake extensions
	called := map[string]int{}
	api.RegisterRequestModifier("ext-a", func(entry *RequestModEntry) {
		called["ext-a"]++
	})
	api.RegisterRequestModifier("ext-b", func(entry *RequestModEntry) {
		called["ext-b"]++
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
	dummy := &RequestModEntry{Body: []byte("test")}
	for _, fn := range mods {
		fn(dummy)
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
	target := forbiddenServer(t).URL + "/admin"
	requestData := map[string]interface{}{
		"url":    target,
		"method": "GET",
	}

	reg := NewRegistry()
	reg.LoadDefaults()
	_, err = reg.InvokeContextMenuAction("403_bypasser.js", action, target, requestData)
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

// TestExtensionConfigStorage verifies that the getConfig/setConfig helpers
// work with the storage provider callbacks.
func TestExtensionConfigStorage(t *testing.T) {
	api := NewExtensionAPI()

	// In-memory config store for testing
	store := make(map[string]map[string]string)
	api.GetStorage = func(extID, key string) string {
		if m, ok := store[extID]; ok {
			return m[key]
		}
		return ""
	}
	api.SetStorage = func(extID, key, value string) error {
		if store[extID] == nil {
			store[extID] = make(map[string]string)
		}
		store[extID][key] = value
		return nil
	}

	src := []byte(`
		registerExtenderCallbacks({ extensionName: "Config Test" });

		// Set a value
		helpers.setConfig("api_key", "secret123");

		// Read it back
		var val = helpers.getConfig("api_key");
		if (val !== "secret123") {
			throw new Error("expected 'secret123', got '" + val + "'");
		}

		// Read non-existent key
		var missing = helpers.getConfig("nonexistent");
		if (missing !== "") {
			throw new Error("expected empty string for missing key, got '" + missing + "'");
		}

		callbacks.printOutput("Config storage works: " + val);
	`)

	ext, err := LoadExtensionFromSource("config_test.js", src, api)
	if err != nil {
		t.Fatalf("load config test extension: %v", err)
	}
	if ext.HasErrors {
		t.Error("extension loaded with errors")
	}

	// Verify the store was populated
	if store["config_test.js"] == nil || store["config_test.js"]["api_key"] != "secret123" {
		t.Errorf("expected store[config_test.js][api_key] = 'secret123', got %v", store)
	}

	outputs := api.DrainOutputs()
	found := false
	for _, o := range outputs {
		if strings.Contains(o.Message, "Config storage works: secret123") {
			found = true
		}
	}
	if !found {
		t.Error("expected output confirming config storage, not found")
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

// TestAllExtensionsContextMenuIntegrity verifies that EVERY extension with
// context menu items has matching handlers, and that those handlers can be
// invoked without JS errors. This is the definitive proof that the GUI
// right-click context menu will work for all extensions.
func TestAllExtensionsContextMenuIntegrity(t *testing.T) {
	entries, err := fs.ReadDir(DefaultExtensions, "defaults")
	if err != nil {
		t.Fatalf("read embedded defaults: %v", err)
	}

	api := NewExtensionAPI()
	totalExtensions := 0
	totalMenuItems := 0
	totalHandlers := 0
	extensionsWithMenus := 0
	extensionsWithScannerChecks := 0
	extensionsWithProxyListeners := 0
	extensionsWithRequestMods := 0
	extensionsWithResponseMods := 0
	var mismatches []string

	for _, entry := range entries {
		if entry.IsDir() || !strings.HasSuffix(entry.Name(), ".js") {
			continue
		}
		src, err := fs.ReadFile(DefaultExtensions, "defaults/"+entry.Name())
		if err != nil {
			t.Errorf("read %s: %v", entry.Name(), err)
			continue
		}
		ext, err := LoadExtensionFromSource(entry.Name(), src, api)
		if err != nil {
			t.Errorf("load %s: %v", entry.Name(), err)
			continue
		}
		totalExtensions++

		if len(ext.ContextMenuItems) > 0 {
			extensionsWithMenus++
			totalMenuItems += len(ext.ContextMenuItems)
			totalHandlers += len(ext.contextMenuHandlers)

			// Verify every menu item has a matching handler
			for _, item := range ext.ContextMenuItems {
				if _, ok := ext.contextMenuHandlers[item.Action]; !ok {
					mismatches = append(mismatches, ext.Name+" ("+entry.Name()+"): menu '"+item.Label+"' action '"+item.Action+"' has NO handler")
				}
			}

			// Verify every handler has a matching menu item
			for action := range ext.contextMenuHandlers {
				found := false
				for _, item := range ext.ContextMenuItems {
					if item.Action == action {
						found = true
						break
					}
				}
				if !found {
					mismatches = append(mismatches, ext.Name+" ("+entry.Name()+"): handler '"+action+"' has NO menu item")
				}
			}
		}

		if ext.Capabilities.HasPassiveScanner {
			extensionsWithScannerChecks++
		}
		if len(ext.proxyListeners) > 0 {
			extensionsWithProxyListeners++
		}
		if ext.Capabilities.HasRequestModifier {
			extensionsWithRequestMods++
		}
		if ext.Capabilities.HasResponseModifier {
			extensionsWithResponseMods++
		}
	}

	// Report any mismatches as failures
	for _, mm := range mismatches {
		t.Errorf("CONTEXT MENU MISMATCH: %s", mm)
	}

	// Summary
	t.Logf("=== ALL EXTENSIONS CONTEXT MENU INTEGRITY ===")
	t.Logf("Total extensions loaded:        %d", totalExtensions)
	t.Logf("Extensions with context menus:   %d", extensionsWithMenus)
	t.Logf("Total context menu items:        %d", totalMenuItems)
	t.Logf("Total registered handlers:       %d", totalHandlers)
	t.Logf("Extensions with scanner checks:  %d", extensionsWithScannerChecks)
	t.Logf("Extensions with proxy listeners: %d", extensionsWithProxyListeners)
	t.Logf("Extensions with request mods:    %d", extensionsWithRequestMods)
	t.Logf("Extensions with response mods:   %d", extensionsWithResponseMods)
	t.Logf("Menu↔Handler mismatches:         %d", len(mismatches))

	// Minimum expectations
	if totalExtensions < 43 {
		t.Errorf("expected at least 43 extensions, got %d", totalExtensions)
	}
	if extensionsWithMenus < 30 {
		t.Errorf("expected at least 30 extensions with context menus, got %d", extensionsWithMenus)
	}
	if len(mismatches) > 0 {
		t.Errorf("%d menu↔handler mismatches found — context menu will be broken for these", len(mismatches))
	}
}

// TestContextMenuHandlersInvocable verifies that context menu handlers can
// actually be called without panicking. This tests the full dispatch path
// that the GUI uses: registry → extension → goja VM → handler function.
func TestContextMenuHandlersInvocable(t *testing.T) {
	reg := NewRegistry()
	if err := reg.LoadDefaults(); err != nil {
		t.Fatalf("load defaults: %v", err)
	}

	// Test data simulating a right-click on a proxy history entry, aimed at
	// a local server so the test never depends on the internet. Handlers that
	// query third-party services (the Wayback Machine) are kept off the
	// network too: they get a refused connection, which they must handle.
	reg.api.httpClient = &http.Client{Timeout: 5 * time.Second, Transport: loopbackOnly{}}
	srv := forbiddenServer(t)
	target := srv.URL + "/test?id=1"
	requestData := map[string]interface{}{
		"url":    target,
		"method": "GET",
		"host":   strings.TrimPrefix(srv.URL, "http://"),
		"path":   "/test",
		"status": 200,
	}

	invoked := 0
	errors := 0
	var errorDetails []string

	for _, ext := range reg.List() {
		if !ext.Enabled || len(ext.ContextMenuItems) == 0 {
			continue
		}
		for _, item := range ext.ContextMenuItems {
			// Invoke each handler — it should not panic or return a JS error
			_, err := reg.InvokeContextMenuAction(ext.ID, item.Action, target, requestData)
			invoked++
			if err != nil {
				errors++
				errorDetails = append(errorDetails, ext.Name+" → "+item.Label+" ("+item.Action+"): "+err.Error())
			}
		}
	}

	for _, detail := range errorDetails {
		t.Errorf("HANDLER ERROR: %s", detail)
	}

	t.Logf("Context menu handlers invoked: %d, errors: %d", invoked, errors)
	if invoked == 0 {
		t.Error("no context menu handlers were invoked — something is wrong with the registry")
	}
}

// loopbackOnly is a transport that refuses every host except 127.0.0.1.
type loopbackOnly struct{}

func (loopbackOnly) RoundTrip(r *http.Request) (*http.Response, error) {
	if r.URL.Hostname() != "127.0.0.1" {
		return nil, fmt.Errorf("test: no network access to %s", r.URL.Host)
	}
	return http.DefaultTransport.RoundTrip(r)
}

// forbiddenServer answers every request with 403, which gives bypass and
// fuzzing handlers something real to work against.
func forbiddenServer(t *testing.T) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusForbidden)
	}))
	t.Cleanup(srv.Close)
	return srv
}
