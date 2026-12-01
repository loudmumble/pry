// Package mcp re-exports the internal MCP server for use by the GUI module.
package mcp

import (
	internal "github.com/loudmumble/pry/internal/mcp"
)

// Serve runs the MCP stdio server reading from in and writing to out.
var Serve = internal.Serve

// ServeStdio runs the MCP server on os.Stdin / os.Stdout.
var ServeStdio = internal.ServeStdio

// ServeTCP starts a TCP-based MCP server on the given address.
var ServeTCP = internal.ServeTCP

// ServeTCPWithProxy starts a TCP-based MCP server attached to a live Proxy.
var ServeTCPWithProxy = internal.ServeTCPWithProxy
