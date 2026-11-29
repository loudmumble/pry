// Package turbo implements the TurboIntruder execution engine — a goja-based
// scripted HTTP attack runner supporting concurrent/race-condition testing.
package turbo

import (
	"bufio"
	"bytes"
	"context"
	"fmt"
	"io"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/dop251/goja"
	"pry-gui/internal/wordlists"
)

// Result is the outcome of a single queued request.
type Result struct {
	ID          int    `json:"id"`
	Status      int    `json:"status"`
	Length      int    `json:"length"`
	DurationMs  int    `json:"duration"`
	Payload     string `json:"payload"`
	Interesting bool   `json:"interesting"`
	Error       string `json:"error,omitempty"`
}

// Stats is emitted when an attack finishes.
type Stats struct {
	Total       int `json:"total"`
	Interesting int `json:"interesting"`
	Errors      int `json:"errors"`
	DurationMs  int `json:"duration"`
}

// AttackRequest captures everything needed to run a TurboIntruder attack.
type AttackRequest struct {
	Script      string `json:"script"`
	RawRequest  string `json:"raw_request"`
	TargetURL   string `json:"target_url"`
	Engine      string `json:"engine"` // http1_threaded | http2_single_packet | http1_last_byte
	Concurrency int    `json:"concurrency"`
	Payloads    string `json:"payloads"` // newline-separated custom payloads
}

// queuedReq is a request waiting to be fired.
type queuedReq struct {
	rawRequest string
	payload    string
	gate       string // "" = fire immediately after script returns
}

// Engine executes TurboIntruder JS scripts.
type Engine struct {
	onResult func(Result)
	onDone   func(Stats)

	mu     sync.Mutex
	queue  []queuedReq
	gates  map[string][]queuedReq
	idGen  atomic.Int64
	cancel context.CancelFunc
}

// NewEngine creates an Engine that calls onResult for each HTTP result and
// onDone when the full attack completes.
func NewEngine(onResult func(Result), onDone func(Stats)) *Engine {
	return &Engine{
		onResult: onResult,
		onDone:   onDone,
		gates:    make(map[string][]queuedReq),
	}
}

// Run executes an AttackRequest, blocking until complete or ctx is cancelled.
func (e *Engine) Run(ctx context.Context, req AttackRequest) error {
	ctx, cancel := context.WithCancel(ctx)
	e.mu.Lock()
	e.cancel = cancel
	e.queue = nil
	e.gates = make(map[string][]queuedReq)
	e.mu.Unlock()
	defer cancel()

	if req.Concurrency <= 0 {
		req.Concurrency = 10
	}

	// Parse the initial raw request so target.request / target.url are available.
	rawReq := req.RawRequest
	if rawReq == "" {
		rawReq = "GET / HTTP/1.1\r\nHost: " + hostFromURL(req.TargetURL) + "\r\n\r\n"
	}
	targetURL := req.TargetURL
	if targetURL == "" {
		targetURL = urlFromRaw(rawReq)
	}

	// Custom payloads list.
	customPayloads := splitLines(req.Payloads)

	// Channels for driving concurrent senders.
	resultCh := make(chan Result, 256)
	doneCh := make(chan struct{})

	// Result collector goroutine.
	var stats Stats
	start := time.Now()
	go func() {
		for r := range resultCh {
			e.onResult(r)
			stats.Total++
			if r.Interesting {
				stats.Interesting++
			}
			if r.Error != "" {
				stats.Errors++
			}
		}
		stats.DurationMs = int(time.Since(start).Milliseconds())
		e.onDone(stats)
		close(doneCh)
	}()

	// Build and run the goja VM.
	if err := e.runScript(ctx, req, rawReq, targetURL, customPayloads, req.Concurrency, resultCh); err != nil {
		close(resultCh)
		<-doneCh
		return err
	}

	close(resultCh)
	<-doneCh
	return ctx.Err()
}

// Abort cancels an in-progress attack.
func (e *Engine) Abort() {
	e.mu.Lock()
	cancel := e.cancel
	e.mu.Unlock()
	if cancel != nil {
		cancel()
	}
}

// ---------- goja execution ----------

func (e *Engine) runScript(
	ctx context.Context,
	req AttackRequest,
	rawRequest, targetURL string,
	customPayloads []string,
	concurrency int,
	resultCh chan<- Result,
) error {
	vm := goja.New()
	vm.SetFieldNameMapper(goja.TagFieldNameMapper("json", true))

	// console.log
	console := vm.NewObject()
	console.Set("log", func(call goja.FunctionCall) goja.Value { return goja.Undefined() })
	console.Set("error", func(call goja.FunctionCall) goja.Value { return goja.Undefined() })
	vm.Set("console", console)

	// target object
	target := vm.NewObject()
	target.Set("url", targetURL)
	target.Set("request", rawRequest)
	vm.Set("target", target)

	// wordlists object
	wl := vm.NewObject()
	wl.Set("fromPayloads", func(call goja.FunctionCall) goja.Value {
		return vm.ToValue(customPayloads)
	})
	wl.Set("fromFile", func(call goja.FunctionCall) goja.Value {
		name := call.Argument(0).String()
		lines, err := wordlists.GetWordlistLines(name)
		if err != nil {
			return vm.ToValue([]string{})
		}
		return vm.ToValue(lines)
	})
	vm.Set("wordlists", wl)

	// Pending queued requests (collected during script execution).
	var pendingMu sync.Mutex
	var pending []queuedReq
	gatePending := make(map[string][]queuedReq)
	var gatesLaunched sync.WaitGroup

	// isInterestingFn is populated after the script is parsed but before attack()
	// runs, so gate fires triggered from within attack() can use it. goja is not
	// goroutine-safe, so every VM call is serialized through vmMu.
	var isInterestingFn goja.Callable
	var vmMu sync.Mutex
	emit := func(r Result) {
		if isInterestingFn != nil {
			vmMu.Lock()
			v, err := isInterestingFn(goja.Undefined(),
				vm.ToValue(r.Status), vm.ToValue(r.Length), vm.ToValue(r.DurationMs))
			if err == nil {
				r.Interesting = v.ToBoolean()
			}
			vmMu.Unlock()
		}
		select {
		case resultCh <- r:
		case <-ctx.Done():
		}
	}

	// Resolve the connection target once — all queued requests share a host.
	tgt, tgtErr := resolveTarget(rawRequest, targetURL)

	// engine object
	eng := vm.NewObject()
	eng.Set("queue", func(call goja.FunctionCall) goja.Value {
		raw := call.Argument(0).String()
		payload := call.Argument(1).String()
		gate := ""
		if len(call.Arguments) > 2 {
			gate = call.Argument(2).String()
		}
		pendingMu.Lock()
		if gate != "" {
			gatePending[gate] = append(gatePending[gate], queuedReq{raw, payload, gate})
		} else {
			pending = append(pending, queuedReq{raw, payload, ""})
		}
		pendingMu.Unlock()
		return goja.Undefined()
	})

	eng.Set("openGate", func(call goja.FunctionCall) goja.Value {
		gateName := call.Argument(0).String()
		pendingMu.Lock()
		reqs := gatePending[gateName]
		delete(gatePending, gateName)
		pendingMu.Unlock()
		if len(reqs) == 0 {
			return goja.Undefined()
		}
		gatesLaunched.Add(1)
		go func() {
			defer gatesLaunched.Done()
			if tgtErr != nil {
				for _, qr := range reqs {
					emit(Result{ID: int(e.idGen.Add(1)), Payload: qr.payload, Error: tgtErr.Error()})
				}
				return
			}
			e.fireRace(ctx, reqs, req.Engine, tgt, concurrency, emit)
		}()
		return goja.Undefined()
	})
	vm.Set("engine", eng)

	// Wire context cancellation to interrupt goja so infinite loops can be aborted.
	stopInterrupt := make(chan struct{})
	defer close(stopInterrupt)
	go func() {
		select {
		case <-ctx.Done():
			vm.Interrupt("execution aborted")
		case <-stopInterrupt:
		}
	}()

	// Parse the script (defines attack + optional isInteresting).
	vmMu.Lock()
	if _, err := vm.RunString(req.Script); err != nil {
		vmMu.Unlock()
		return fmt.Errorf("script compile error: %w", err)
	}
	attackFn, ok := goja.AssertFunction(vm.Get("attack"))
	if !ok {
		vmMu.Unlock()
		return fmt.Errorf("script must define function attack(target, wordlists, engine)")
	}
	if fn := vm.Get("isInteresting"); fn != nil && !goja.IsUndefined(fn) && !goja.IsNull(fn) {
		isInterestingFn, _ = goja.AssertFunction(fn)
	}

	// Run attack(): queues requests and may open gates (which fire asynchronously
	// and wait on vmMu before invoking isInterestingFn).
	_, runErr := attackFn(goja.Undefined(), vm.Get("target"), vm.Get("wordlists"), vm.Get("engine"))
	vmMu.Unlock()
	if runErr != nil {
		return fmt.Errorf("script runtime error: %w", runErr)
	}

	// Wait for any gate goroutines launched during script execution.
	gatesLaunched.Wait()

	// Fire remaining non-gated requests.
	pendingMu.Lock()
	remaining := pending
	pending = nil
	// Also fire any ungated gate buckets.
	for _, reqs := range gatePending {
		remaining = append(remaining, reqs...)
	}
	pendingMu.Unlock()

	if len(remaining) > 0 {
		if tgtErr != nil {
			for _, qr := range remaining {
				emit(Result{ID: int(e.idGen.Add(1)), Payload: qr.payload, Error: tgtErr.Error()})
			}
		} else {
			e.fireThreaded(ctx, remaining, tgt, concurrency, emit)
		}
	}

	return nil
}

// fireRace dispatches a synchronized gate group to the engine the user selected.
// http1_threaded is best-effort concurrent (not a true race primitive); the
// last-byte and single-packet engines provide genuine race synchronization.
func (e *Engine) fireRace(ctx context.Context, reqs []queuedReq, engineMode string, tgt connTarget, concurrency int, emit func(Result)) {
	switch engineMode {
	case "http2_single_packet", "http2":
		e.fireH2SinglePacket(ctx, reqs, tgt, emit)
	case "http1_last_byte":
		e.fireLastByteSync(ctx, reqs, tgt, emit)
	default: // http1_threaded
		e.fireThreaded(ctx, reqs, tgt, concurrency, emit)
	}
}

// ---------- HTTP/1.1 request parsing ----------

// parseRawHTTPRequest converts a raw HTTP request string into an *http.Request.
// Supports both HTTP/1.0 and HTTP/1.1 style with CRLF or LF line endings.
func parseRawHTTPRequest(raw string) (*http.Request, error) {
	raw = strings.ReplaceAll(raw, "\r\n", "\n")
	raw = strings.ReplaceAll(raw, "\r", "\n")

	reader := bufio.NewReader(strings.NewReader(raw))

	// Read request line.
	requestLine, err := reader.ReadString('\n')
	if err != nil && requestLine == "" {
		return nil, fmt.Errorf("empty raw request")
	}
	parts := strings.Fields(strings.TrimSpace(requestLine))
	if len(parts) < 2 {
		return nil, fmt.Errorf("malformed request line: %q", requestLine)
	}
	method := parts[0]
	requestURI := parts[1]

	// Read headers.
	headers := make(map[string]string)
	var host string
	for {
		line, err := reader.ReadString('\n')
		line = strings.TrimRight(line, "\r\n")
		if line == "" {
			break
		}
		if err != nil {
			break
		}
		idx := strings.IndexByte(line, ':')
		if idx < 0 {
			continue
		}
		key := strings.TrimSpace(line[:idx])
		val := strings.TrimSpace(line[idx+1:])
		headers[key] = val
		if strings.EqualFold(key, "host") {
			host = val
		}
	}

	// Read body.
	var bodyBuf bytes.Buffer
	_, _ = io.Copy(&bodyBuf, reader)

	// Build the full URL.
	scheme := "http"
	if strings.Contains(host, ":443") {
		scheme = "https"
	}
	var fullURL string
	if strings.HasPrefix(requestURI, "http://") || strings.HasPrefix(requestURI, "https://") {
		fullURL = requestURI
	} else {
		fullURL = scheme + "://" + host + requestURI
	}

	var body io.Reader
	if bodyBuf.Len() > 0 {
		body = &bodyBuf
	}

	req, err := http.NewRequest(method, fullURL, body)
	if err != nil {
		return nil, err
	}

	for k, v := range headers {
		if strings.EqualFold(k, "host") {
			req.Host = v
			continue
		}
		req.Header.Set(k, v)
	}

	return req, nil
}

// ---------- helpers ----------

func hostFromURL(u string) string {
	u = strings.TrimPrefix(u, "https://")
	u = strings.TrimPrefix(u, "http://")
	if idx := strings.IndexByte(u, '/'); idx >= 0 {
		return u[:idx]
	}
	return u
}

func urlFromRaw(raw string) string {
	raw = strings.ReplaceAll(raw, "\r\n", "\n")
	lines := strings.SplitN(raw, "\n", 3)
	if len(lines) < 1 {
		return ""
	}
	parts := strings.Fields(lines[0])
	if len(parts) < 2 {
		return ""
	}
	// Need Host header.
	host := ""
	for _, line := range lines[1:] {
		line = strings.TrimRight(line, "\r")
		if strings.HasPrefix(strings.ToLower(line), "host:") {
			host = strings.TrimSpace(line[5:])
			break
		}
	}
	path := parts[1]
	if host == "" {
		return path
	}
	return "http://" + host + path
}

func splitLines(s string) []string {
	var out []string
	for _, line := range strings.Split(s, "\n") {
		line = strings.TrimSpace(line)
		if line != "" {
			out = append(out, line)
		}
	}
	return out
}
