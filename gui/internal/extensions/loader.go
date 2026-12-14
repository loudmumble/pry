package extensions

import (
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"time"

	"github.com/dop251/goja"
)

// ContextMenuEntry is a menu item an extension registers for on-demand invocation.
type ContextMenuEntry struct {
	Label  string `json:"label"`
	Action string `json:"action"`
}

// ExtensionCapabilities tracks what an extension registered, so the UI can
// decide which actions to surface without probing each extension at runtime.
type ExtensionCapabilities struct {
	HasPassiveScanner   bool `json:"has_passive_scanner"`
	HasActiveScanner    bool `json:"has_active_scanner"` // has context menu actions that test
	HasContextMenuItems bool `json:"has_context_menu_items"`
	HasRequestModifier  bool `json:"has_request_modifier"`
	HasResponseModifier bool `json:"has_response_modifier"`
}

// Extension represents a loaded JavaScript extension.
type Extension struct {
	ID               string                `json:"id"`
	Name             string                `json:"name"`
	Description      string                `json:"description"`
	Version          string                `json:"version"`
	Author           string                `json:"author"`
	Enabled          bool                  `json:"enabled"`
	HasErrors        bool                  `json:"has_errors"`
	Builtin          bool                  `json:"builtin"`
	Path             string                `json:"path"`
	ContextMenuItems []ContextMenuEntry    `json:"context_menu_items"`
	Capabilities     ExtensionCapabilities `json:"capabilities"`

	vmMu                sync.Mutex // protects all goja Runtime access (goja is not goroutine-safe)
	runtime             *goja.Runtime
	proxyListeners      []goja.Value
	scannerChecks       []goja.Value
	requestModifiers    []goja.Value // JS functions registered via registerRequestModifier
	responseModifiers   []goja.Value // JS functions registered via registerResponseModifier
	contextMenuHandlers map[string]goja.Callable
	api                 *ExtensionAPI
}

// LoadExtension loads a JavaScript extension from a file path.
// The extension ID uses the full path to avoid collisions between files
// with the same base name in different directories.
func LoadExtension(path string, api *ExtensionAPI) (*Extension, error) {
	src, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read extension file: %w", err)
	}

	ext := &Extension{
		ID:                  path,
		Name:                filepath.Base(path),
		Enabled:             true,
		Path:                path,
		api:                 api,
		contextMenuHandlers: make(map[string]goja.Callable),
	}

	if err := setupExtensionRuntime(ext, src, api); err != nil {
		return ext, err
	}
	ext.populateCapabilities()
	return ext, nil
}

// LoadExtensionFromSource loads a JavaScript extension from raw source bytes.
// Used for loading embedded default extensions.
func LoadExtensionFromSource(id string, src []byte, api *ExtensionAPI) (*Extension, error) {
	ext := &Extension{
		ID:                  id,
		Name:                id,
		Enabled:             true,
		Builtin:             true,
		api:                 api,
		contextMenuHandlers: make(map[string]goja.Callable),
	}

	if err := setupExtensionRuntime(ext, src, api); err != nil {
		return ext, err
	}
	ext.populateCapabilities()
	return ext, nil
}

// setupExtensionRuntime creates a goja VM, injects the standard API surface
// (console, helpers, registerExtenderCallbacks, callbacks), and executes the
// extension source code. Shared by LoadExtension and LoadExtensionFromSource.
func setupExtensionRuntime(ext *Extension, src []byte, api *ExtensionAPI) error {
	vm := goja.New()
	// Use json tags for Go struct field names so extensions can access
	// RequestInfo.URL as req.url, ResponseInfo.Status as resp.status, etc.
	vm.SetFieldNameMapper(goja.TagFieldNameMapper("json", true))
	ext.runtime = vm

	// Inject console object
	console := vm.NewObject()
	console.Set("log", func(call goja.FunctionCall) goja.Value {
		args := make([]string, len(call.Arguments))
		for i, arg := range call.Arguments {
			args[i] = arg.String()
		}
		msg := ""
		for i, a := range args {
			if i > 0 {
				msg += " "
			}
			msg += a
		}
		api.AddOutput(msg, "info")
		return goja.Undefined()
	})
	console.Set("error", func(call goja.FunctionCall) goja.Value {
		args := make([]string, len(call.Arguments))
		for i, arg := range call.Arguments {
			args[i] = arg.String()
		}
		msg := ""
		for i, a := range args {
			if i > 0 {
				msg += " "
			}
			msg += a
		}
		api.AddOutput(msg, "error")
		return goja.Undefined()
	})
	vm.Set("console", console)

	// Inject helpers object
	helpers := vm.NewObject()
	helpers.Set("base64Encode", api.Base64Encode)
	helpers.Set("base64Decode", api.Base64Decode)
	helpers.Set("urlEncode", api.URLEncode)
	helpers.Set("urlDecode", api.URLDecode)
	helpers.Set("analyzeRequest", api.AnalyzeRequest)
	helpers.Set("analyzeResponse", api.AnalyzeResponse)

	// makeHttpRequest(method, url [, headers, body]) -> {status, body, headers}
	helpers.Set("makeHttpRequest", func(call goja.FunctionCall) goja.Value {
		method := call.Argument(0).String()
		reqURL := call.Argument(1).String()
		var hdrs map[string]string
		if len(call.Arguments) > 2 && !goja.IsUndefined(call.Arguments[2]) && !goja.IsNull(call.Arguments[2]) {
			hdrsObj := call.Arguments[2].ToObject(vm)
			hdrs = make(map[string]string)
			for _, k := range hdrsObj.Keys() {
				hdrs[k] = hdrsObj.Get(k).String()
			}
		}
		var body string
		if len(call.Arguments) > 3 && !goja.IsUndefined(call.Arguments[3]) {
			body = call.Arguments[3].String()
		}
		resp := api.MakeHTTPRequest(method, reqURL, hdrs, body)
		return vm.ToValue(resp)
	})

	// getProxyHistory(limit) -> [{method, url, status, ...}]
	helpers.Set("getProxyHistory", func(call goja.FunctionCall) goja.Value {
		limit := 100
		if len(call.Arguments) > 0 && !goja.IsUndefined(call.Arguments[0]) {
			if v := call.Arguments[0].ToInteger(); v > 0 {
				limit = int(v)
			}
		}
		if api.GetProxyHistory != nil {
			return vm.ToValue(api.GetProxyHistory(limit))
		}
		return vm.ToValue([]map[string]interface{}{})
	})

	// getScanIssues() -> [{name, severity, url, ...}]
	helpers.Set("getScanIssues", func(call goja.FunctionCall) goja.Value {
		if api.GetScanIssues != nil {
			return vm.ToValue(api.GetScanIssues())
		}
		return vm.ToValue([]map[string]interface{}{})
	})

	// getSiteMap() -> [{host, paths: [{path, method, status, count}]}]
	helpers.Set("getSiteMap", func(call goja.FunctionCall) goja.Value {
		if api.GetSiteMap != nil {
			return vm.ToValue(api.GetSiteMap())
		}
		return vm.ToValue([]map[string]interface{}{})
	})

	// createIssue(title, severity, description, url)
	helpers.Set("createIssue", func(call goja.FunctionCall) goja.Value {
		if len(call.Arguments) < 4 {
			api.AddOutput("createIssue requires 4 arguments: title, severity, description, url", "error")
			return goja.Undefined()
		}
		title := call.Arguments[0].String()
		severity := call.Arguments[1].String()
		description := call.Arguments[2].String()
		issueURL := call.Arguments[3].String()
		if api.CreateIssue != nil {
			if err := api.CreateIssue(title, severity, description, issueURL); err != nil {
				api.AddOutput(fmt.Sprintf("createIssue error: %v", err), "error")
			}
		} else {
			api.AddOutput("createIssue: tracker not connected", "warn")
		}
		return goja.Undefined()
	})

	// reportFinding(name, severity, detail, url) — convenience wrapper around createIssue
	helpers.Set("reportFinding", func(call goja.FunctionCall) goja.Value {
		if len(call.Arguments) < 4 {
			api.AddOutput("reportFinding requires 4 arguments: name, severity, detail, url", "error")
			return goja.Undefined()
		}
		name := call.Arguments[0].String()
		severity := call.Arguments[1].String()
		detail := call.Arguments[2].String()
		findingURL := call.Arguments[3].String()
		if api.CreateIssue != nil {
			if err := api.CreateIssue(name, severity, detail, findingURL); err != nil {
				api.AddOutput(fmt.Sprintf("reportFinding error: %v", err), "error")
			}
		} else {
			api.AddOutput("reportFinding: tracker not connected", "warn")
		}
		return goja.Undefined()
	})

	// getResponseBody(url) -> string — fetches a URL via GET and returns the body
	helpers.Set("getResponseBody", func(call goja.FunctionCall) goja.Value {
		if len(call.Arguments) < 1 || goja.IsUndefined(call.Arguments[0]) {
			return vm.ToValue("")
		}
		reqURL := call.Arguments[0].String()
		resp := api.MakeHTTPRequest("GET", reqURL, nil, "")
		return vm.ToValue(resp.Body)
	})

	// OOB/Collaborator helpers — generate real Interactsh payloads and poll for interactions.
	helpers.Set("generateCollaboratorPayload", func(call goja.FunctionCall) goja.Value {
		protocol := "dns"
		if len(call.Arguments) > 0 && !goja.IsUndefined(call.Arguments[0]) {
			protocol = call.Arguments[0].String()
		}
		payload := api.GenerateCollaboratorPayload(protocol)
		return vm.ToValue(payload)
	})
	helpers.Set("pollCollaboratorInteractions", func(call goja.FunctionCall) goja.Value {
		if api.PollCollaborator == nil {
			return vm.ToValue([]map[string]interface{}{})
		}
		interactions, err := api.PollCollaborator()
		if err != nil {
			api.AddOutput("pollCollaboratorInteractions: "+err.Error(), "error")
			return vm.ToValue([]map[string]interface{}{})
		}
		return vm.ToValue(interactions)
	})

	// Per-extension persistent config: getConfig(key) / setConfig(key, value)
	helpers.Set("getConfig", func(call goja.FunctionCall) goja.Value {
		if api.GetStorage == nil || len(call.Arguments) < 1 {
			return vm.ToValue("")
		}
		key := call.Arguments[0].String()
		return vm.ToValue(api.GetStorage(ext.ID, key))
	})
	helpers.Set("setConfig", func(call goja.FunctionCall) goja.Value {
		if api.SetStorage == nil || len(call.Arguments) < 2 {
			return goja.Undefined()
		}
		key := call.Arguments[0].String()
		value := call.Arguments[1].String()
		if err := api.SetStorage(ext.ID, key, value); err != nil {
			api.AddOutput(fmt.Sprintf("[%s] setConfig error: %v", ext.Name, err), "error")
		}
		return goja.Undefined()
	})

	vm.Set("helpers", helpers)

	// Inject registerExtenderCallbacks
	vm.Set("registerExtenderCallbacks", func(call goja.FunctionCall) goja.Value {
		if len(call.Arguments) < 1 {
			return goja.Undefined()
		}
		cbObj := call.Arguments[0].ToObject(vm)

		if name := cbObj.Get("extensionName"); name != nil && !goja.IsUndefined(name) {
			ext.Name = name.String()
		}
		if desc := cbObj.Get("extensionDescription"); desc != nil && !goja.IsUndefined(desc) {
			ext.Description = desc.String()
		}
		if ver := cbObj.Get("extensionVersion"); ver != nil && !goja.IsUndefined(ver) {
			ext.Version = ver.String()
		}
		if author := cbObj.Get("extensionAuthor"); author != nil && !goja.IsUndefined(author) {
			ext.Author = author.String()
		}

		return goja.Undefined()
	})

	// Callbacks object for Burp-style registration
	callbacks := vm.NewObject()
	callbacks.Set("setExtensionName", func(call goja.FunctionCall) goja.Value {
		if len(call.Arguments) >= 1 {
			ext.Name = call.Arguments[0].String()
		}
		return goja.Undefined()
	})
	callbacks.Set("addProxyListener", func(call goja.FunctionCall) goja.Value {
		if len(call.Arguments) >= 1 {
			ext.proxyListeners = append(ext.proxyListeners, call.Arguments[0])
		}
		return goja.Undefined()
	})
	callbacks.Set("addScannerCheck", func(call goja.FunctionCall) goja.Value {
		if len(call.Arguments) >= 1 {
			ext.scannerChecks = append(ext.scannerChecks, call.Arguments[0])
		}
		return goja.Undefined()
	})
	callbacks.Set("addContextMenuItem", func(call goja.FunctionCall) goja.Value {
		if len(call.Arguments) >= 2 {
			label := call.Arguments[0].String()
			action := call.Arguments[1].String()
			if label != "" && action != "" {
				ext.ContextMenuItems = append(ext.ContextMenuItems, ContextMenuEntry{Label: label, Action: action})
			}
		}
		return goja.Undefined()
	})
	callbacks.Set("registerContextMenuHandler", func(call goja.FunctionCall) goja.Value {
		if len(call.Arguments) >= 2 {
			action := call.Arguments[0].String()
			fn, ok := goja.AssertFunction(call.Arguments[1])
			if ok && action != "" {
				ext.contextMenuHandlers[action] = fn
			}
		}
		return goja.Undefined()
	})
	callbacks.Set("getHelpers", func(call goja.FunctionCall) goja.Value {
		return vm.ToValue(helpers)
	})
	callbacks.Set("printOutput", func(call goja.FunctionCall) goja.Value {
		if len(call.Arguments) >= 1 {
			api.AddOutput(call.Arguments[0].String(), "info")
		}
		return goja.Undefined()
	})
	callbacks.Set("printError", func(call goja.FunctionCall) goja.Value {
		if len(call.Arguments) >= 1 {
			api.AddOutput(call.Arguments[0].String(), "error")
		}
		return goja.Undefined()
	})
	// registerRequestModifier(fn) stores a JS callback for request modification.
	// The JS function receives {headers: {name: [values]}, body: string} and can
	// modify both headers and body. Return the modified object or undefined to skip.
	// Wired to proxy via Proxy.SetRequestModHandler in gui/app.go StartProxy.
	callbacks.Set("registerRequestModifier", func(call goja.FunctionCall) goja.Value {
		if len(call.Arguments) < 1 {
			return goja.Undefined()
		}
		jsFn := call.Arguments[0]
		if _, ok := goja.AssertFunction(jsFn); !ok {
			api.AddOutput("registerRequestModifier: argument must be a function", "error")
			return goja.Undefined()
		}
		ext.requestModifiers = append(ext.requestModifiers, jsFn)
		api.RegisterRequestModifier(ext.ID, func(entry *RequestModEntry) {
			ext.vmMu.Lock()
			defer ext.vmMu.Unlock()
			defer ext.guard()()
			fn, _ := goja.AssertFunction(jsFn)
			// Convert headers to flat map for JS (name -> first value)
			jsHeaders := make(map[string]string)
			for k, vals := range entry.Headers {
				if len(vals) > 0 {
					jsHeaders[k] = vals[0]
				}
			}
			reqObj := map[string]interface{}{
				"headers": jsHeaders,
				"body":    string(entry.Body),
			}
			result, err := fn(goja.Undefined(), vm.ToValue(reqObj))
			if err != nil {
				api.AddOutput(fmt.Sprintf("[%s] requestModifier error: %v", ext.Name, err), "error")
				return
			}
			if result == nil || goja.IsUndefined(result) {
				return
			}
			// Read back modifications from JS object
			obj := result.ToObject(vm)
			if obj == nil {
				return
			}
			// Read modified headers
			hdrVal := obj.Get("headers")
			if hdrVal != nil && !goja.IsUndefined(hdrVal) {
				exported := hdrVal.Export()
				if hdrMap, ok := exported.(map[string]interface{}); ok {
					for k, v := range hdrMap {
						entry.Headers[k] = []string{fmt.Sprintf("%v", v)}
					}
				}
			}
			// Read modified body
			bodyVal := obj.Get("body")
			if bodyVal != nil && !goja.IsUndefined(bodyVal) {
				entry.Body = []byte(bodyVal.String())
			}
		})
		return goja.Undefined()
	})
	// registerResponseModifier(fn) — same pattern as request modifier but for responses.
	callbacks.Set("registerResponseModifier", func(call goja.FunctionCall) goja.Value {
		if len(call.Arguments) < 1 {
			return goja.Undefined()
		}
		jsFn := call.Arguments[0]
		if _, ok := goja.AssertFunction(jsFn); !ok {
			api.AddOutput("registerResponseModifier: argument must be a function", "error")
			return goja.Undefined()
		}
		ext.responseModifiers = append(ext.responseModifiers, jsFn)
		api.RegisterResponseModifier(ext.ID, func(entry *ResponseModEntry) {
			ext.vmMu.Lock()
			defer ext.vmMu.Unlock()
			defer ext.guard()()
			fn, _ := goja.AssertFunction(jsFn)
			jsHeaders := make(map[string]string)
			for k, vals := range entry.Headers {
				if len(vals) > 0 {
					jsHeaders[k] = vals[0]
				}
			}
			respObj := map[string]interface{}{
				"headers": jsHeaders,
				"body":    string(entry.Body),
			}
			result, err := fn(goja.Undefined(), vm.ToValue(respObj))
			if err != nil {
				api.AddOutput(fmt.Sprintf("[%s] responseModifier error: %v", ext.Name, err), "error")
				return
			}
			if result == nil || goja.IsUndefined(result) {
				return
			}
			obj := result.ToObject(vm)
			if obj == nil {
				return
			}
			hdrVal := obj.Get("headers")
			if hdrVal != nil && !goja.IsUndefined(hdrVal) {
				exported := hdrVal.Export()
				if hdrMap, ok := exported.(map[string]interface{}); ok {
					for k, v := range hdrMap {
						entry.Headers[k] = []string{fmt.Sprintf("%v", v)}
					}
				}
			}
			bodyVal := obj.Get("body")
			if bodyVal != nil && !goja.IsUndefined(bodyVal) {
				entry.Body = []byte(bodyVal.String())
			}
		})
		return goja.Undefined()
	})
	vm.Set("callbacks", callbacks)

	// Run the extension script
	stop := ext.guard()
	_, err := vm.RunString(string(src))
	stop()
	if err != nil {
		ext.HasErrors = true
		return fmt.Errorf("execute extension: %w", err)
	}
	return nil
}

// CallProxyListeners invokes all registered proxy listeners with request/response data.
func (ext *Extension) CallProxyListeners(req RequestInfo, resp ResponseInfo) []Issue {
	if !ext.Enabled || ext.runtime == nil {
		return nil
	}

	ext.vmMu.Lock()
	defer ext.vmMu.Unlock()
	defer ext.guard()()

	var issues []Issue
	vm := ext.runtime

	for _, listener := range ext.proxyListeners {
		obj := listener.ToObject(vm)

		// Call requestReceived if it exists
		reqReceivedFn := obj.Get("requestReceived")
		if reqReceivedFn != nil && !goja.IsUndefined(reqReceivedFn) {
			fn, ok := goja.AssertFunction(reqReceivedFn)
			if ok {
				result, err := fn(listener, vm.ToValue(req), vm.ToValue(resp))
				if err != nil {
					ext.api.AddOutput(fmt.Sprintf("[%s] requestReceived error: %v", ext.Name, err), "error")
				} else if result != nil && !goja.IsUndefined(result) {
					issues = append(issues, extractIssues(vm, result)...)
				}
			}
		}

		// Call responseReceived if it exists
		respReceivedFn := obj.Get("responseReceived")
		if respReceivedFn != nil && !goja.IsUndefined(respReceivedFn) {
			fn, ok := goja.AssertFunction(respReceivedFn)
			if ok {
				result, err := fn(listener, vm.ToValue(req), vm.ToValue(resp))
				if err != nil {
					ext.api.AddOutput(fmt.Sprintf("[%s] responseReceived error: %v", ext.Name, err), "error")
				} else if result != nil && !goja.IsUndefined(result) {
					issues = append(issues, extractIssues(vm, result)...)
				}
			}
		}
	}

	return issues
}

// CallScannerChecks invokes all registered scanner checks.
func (ext *Extension) CallScannerChecks(req RequestInfo, resp ResponseInfo) []Issue {
	if !ext.Enabled || ext.runtime == nil {
		return nil
	}

	ext.vmMu.Lock()
	defer ext.vmMu.Unlock()
	defer ext.guard()()

	var issues []Issue
	vm := ext.runtime

	for _, check := range ext.scannerChecks {
		obj := check.ToObject(vm)

		passiveFn := obj.Get("passiveAuditRequest")
		if passiveFn != nil && !goja.IsUndefined(passiveFn) {
			fn, ok := goja.AssertFunction(passiveFn)
			if ok {
				result, err := fn(check, vm.ToValue(req), vm.ToValue(resp))
				if err != nil {
					ext.api.AddOutput(fmt.Sprintf("[%s] passiveAuditRequest error: %v", ext.Name, err), "error")
				} else if result != nil && !goja.IsUndefined(result) {
					issues = append(issues, extractIssues(vm, result)...)
				}
			}
		}
	}

	return issues
}

func extractIssues(vm *goja.Runtime, val goja.Value) []Issue {
	var issues []Issue
	exported := val.Export()

	switch v := exported.(type) {
	case []interface{}:
		for _, item := range v {
			if m, ok := item.(map[string]interface{}); ok {
				issue := Issue{
					Name:        getString(m, "name"),
					Detail:      getString(m, "detail"),
					Severity:    getString(m, "severity"),
					Confidence:  getString(m, "confidence"),
					Remediation: getString(m, "remediation"),
					URL:         getString(m, "url"),
				}
				if issue.Name != "" {
					issues = append(issues, issue)
				}
			}
		}
	case map[string]interface{}:
		issue := Issue{
			Name:        getString(v, "name"),
			Detail:      getString(v, "detail"),
			Severity:    getString(v, "severity"),
			Confidence:  getString(v, "confidence"),
			Remediation: getString(v, "remediation"),
			URL:         getString(v, "url"),
		}
		if issue.Name != "" {
			issues = append(issues, issue)
		}
	}
	return issues
}

func getString(m map[string]interface{}, key string) string {
	if v, ok := m[key]; ok {
		if s, ok := v.(string); ok {
			return s
		}
	}
	return ""
}

// HasScannerChecks returns true if the extension registered any scanner check callbacks.
func (ext *Extension) HasScannerChecks() bool {
	return len(ext.scannerChecks) > 0
}

// HasProxyListeners returns true if the extension registered any proxy listener callbacks.
func (ext *Extension) HasProxyListeners() bool {
	return len(ext.proxyListeners) > 0
}

// InvokeContextMenuAction calls a handler registered for the given action string.
// targetURL is the URL the user right-clicked on; requestData contains optional
// context such as method, headers, body from proxy history.
func (ext *Extension) InvokeContextMenuAction(action string, targetURL string, requestData map[string]interface{}) (interface{}, error) {
	if !ext.Enabled || ext.runtime == nil {
		return nil, fmt.Errorf("extension %q is disabled or not loaded", ext.ID)
	}

	ext.vmMu.Lock()
	defer ext.vmMu.Unlock()
	defer ext.guardFor(actionTimeout)()

	handler, ok := ext.contextMenuHandlers[action]
	if !ok {
		return nil, fmt.Errorf("no handler for action %q", action)
	}
	result, err := handler(goja.Undefined(), ext.runtime.ToValue(targetURL), ext.runtime.ToValue(requestData))
	if err != nil {
		return nil, err
	}
	return result.Export(), nil
}

// populateCapabilities derives capability flags from the callbacks the extension
// registered during setup. Called once after setupExtensionRuntime completes.
func (ext *Extension) populateCapabilities() {
	ext.Capabilities = ExtensionCapabilities{
		HasPassiveScanner:   len(ext.scannerChecks) > 0,
		HasActiveScanner:    len(ext.contextMenuHandlers) > 0,
		HasContextMenuItems: len(ext.ContextMenuItems) > 0,
		HasRequestModifier:  len(ext.requestModifiers) > 0,
		HasResponseModifier: len(ext.responseModifiers) > 0,
	}
}

// callTimeout bounds a single call into extension code. Modifiers and
// listeners run inline with proxied traffic, so a script stuck in a loop
// would otherwise stall every request.
var callTimeout = 5 * time.Second

// actionTimeout bounds a context-menu action. Actions are started by the user
// and typically send many requests (race tests, ID sweeps, bypass lists), so
// they get far longer than inline callbacks.
var actionTimeout = 2 * time.Minute

// guard interrupts the extension's runtime if the caller is still inside it
// after callTimeout. Call the returned func when the JS call has returned.
func (ext *Extension) guard() func() { return ext.guardFor(callTimeout) }

// guardFor is guard with an explicit budget.
func (ext *Extension) guardFor(limit time.Duration) func() {
	vm := ext.runtime
	if vm == nil {
		return func() {}
	}
	fired := make(chan struct{})
	t := time.AfterFunc(limit, func() {
		vm.Interrupt(fmt.Sprintf("extension call exceeded %s", limit))
		close(fired)
	})
	return func() {
		if !t.Stop() {
			<-fired
		}
		vm.ClearInterrupt()
	}
}
