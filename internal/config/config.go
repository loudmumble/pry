// Package config holds build-time configuration for Proteus.
package config

// Version is set via -ldflags at build time.
var Version = "0.1.0"

// DefaultProxyPort is the default port for the intercepting proxy.
const DefaultProxyPort = 8888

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
