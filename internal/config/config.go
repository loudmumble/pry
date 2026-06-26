// Package config holds build-time configuration for Pry.
package config

// Version is the fallback build version when -ldflags does not override it.
// Keep in lockstep with the VERSION file (the Makefile/install.sh inject that
// value at build time); a stale constant here mislabels `go run` builds.
var Version = "1.0.3"

// DefaultProxyPort is the default port for the intercepting proxy (where you point
// your browser/target — a user-facing listener, not the fleet service port).
const DefaultProxyPort = 8888

// DefaultServePort is the default REST API port — pry's fleet service port, in the
// Structured Anarchy purple/agents band (PORTS.md). Override with PRY_PORT.
const DefaultServePort = 9305

// DefaultProxyAddr is the default listen address.
const DefaultProxyAddr = "127.0.0.1"

// DefaultTimeout is the default HTTP request timeout in seconds.
const DefaultTimeout = 30

// DefaultHistoryLimit is the default max history entries returned.
const DefaultHistoryLimit = 50

// DefaultConcurrency is the default number of concurrent intruder workers.
const DefaultConcurrency = 10

// InteractshDefaultServer is the default interactsh server.
const InteractshDefaultServer = "oast.pro"

// MaxBodyCaptureSize is the maximum request/response body size the proxy will
// buffer into memory (10 MB). Larger bodies are truncated for history storage
// but streamed through to the client unmodified.
const MaxBodyCaptureSize = 10 * 1024 * 1024

// MaxWebSocketFrameSize is the maximum WebSocket frame payload the proxy will
// accept (128 MB). Frames exceeding this are rejected.
const MaxWebSocketFrameSize = 128 * 1024 * 1024

// MaxAutoFuzzConcurrency limits how many auto-fuzz goroutines can run at once.
const MaxAutoFuzzConcurrency = 3

// MaxLeafCertCacheSize is the max number of leaf TLS certs cached for MITM.
const MaxLeafCertCacheSize = 10000
