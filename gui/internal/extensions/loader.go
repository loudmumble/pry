package extensions

import (
	"fmt"
	"os"
	"path/filepath"

	"github.com/dop251/goja"
)

// ContextMenuEntry is a menu item an extension registers for on-demand invocation.
type ContextMenuEntry struct {
	Label  string `json:"label"`
	Action string `json:"action"`
}

// Extension represents a loaded JavaScript extension.
type Extension struct {
	ID               string             `json:"id"`
	Name             string             `json:"name"`
	Description      string             `json:"description"`
	Version          string             `json:"version"`
	Author           string             `json:"author"`
	Enabled          bool               `json:"enabled"`
	HasErrors        bool               `json:"has_errors"`
	Builtin          bool               `json:"builtin"`
	Path             string             `json:"path"`
	ContextMenuItems []ContextMenuEntry `json:"context_menu_items"`

	runtime        *goja.Runtime
	proxyListeners []goja.Value
	scannerChecks  []goja.Value
	api            *ExtensionAPI
}

// LoadExtension loads a JavaScript extension from a file path.
func LoadExtension(path string, api *ExtensionAPI) (*Extension, error) {
	src, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read extension file: %w", err)
	}

	ext := &Extension{
		ID:      filepath.Base(path),
		Name:    filepath.Base(path),
		Enabled: true,
		Path:    path,
		api:     api,
	}

	vm := goja.New()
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
	vm.Set("helpers", helpers)

	// Inject registerExtenderCallbacks
	vm.Set("registerExtenderCallbacks", func(call goja.FunctionCall) goja.Value {
		if len(call.Arguments) < 1 {
			return goja.Undefined()
		}
		cbObj := call.Arguments[0].ToObject(vm)

		// Extract extension metadata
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
	vm.Set("callbacks", callbacks)

	// Run the extension script
	_, err = vm.RunString(string(src))
	if err != nil {
		ext.HasErrors = true
		return ext, fmt.Errorf("execute extension: %w", err)
	}

	return ext, nil
}

// LoadExtensionFromSource loads a JavaScript extension from raw source bytes.
// Used for loading embedded default extensions.
func LoadExtensionFromSource(id string, src []byte, api *ExtensionAPI) (*Extension, error) {
	ext := &Extension{
		ID:      id,
		Name:    id,
		Enabled: true,
		Builtin: true,
		api:     api,
	}

	vm := goja.New()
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
	vm.Set("callbacks", callbacks)

	// Run the extension script
	_, err := vm.RunString(string(src))
	if err != nil {
		ext.HasErrors = true
		return ext, fmt.Errorf("execute extension: %w", err)
	}

	return ext, nil
}

// CallProxyListeners invokes all registered proxy listeners with request/response data.
func (ext *Extension) CallProxyListeners(req RequestInfo, resp ResponseInfo) []Issue {
	if !ext.Enabled || ext.runtime == nil {
		return nil
	}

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

	var issues []Issue
	vm := ext.runtime

	for _, check := range ext.scannerChecks {
		obj := check.ToObject(vm)

		passiveFn := obj.Get("passiveAuditRequest")
		if passiveFn != nil && !goja.IsUndefined(passiveFn) {
			fn, ok := goja.AssertFunction(passiveFn)
			if ok {
				result, err := fn(check, vm.ToValue(req), vm.ToValue(resp))
				if err == nil && result != nil && !goja.IsUndefined(result) {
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
