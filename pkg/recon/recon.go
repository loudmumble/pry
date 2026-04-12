// Package recon re-exports the internal recon package for GUI access.
package recon

import internal "github.com/loudmumble/pry/internal/recon"

type (
	Config   = internal.Config
	Result   = internal.Result
	LiveHost = internal.LiveHost
)

var (
	Run = internal.Run
)
