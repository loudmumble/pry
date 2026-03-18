package ai

import internal "github.com/loudmumble/proteus/internal/ai"

type (
	Message        = internal.Message
	StreamChunk    = internal.StreamChunk
	Provider       = internal.Provider
	ProviderConfig = internal.ProviderConfig
	Config         = internal.Config
	Registry       = internal.Registry
)

var (
	NewRegistry   = internal.NewRegistry
	DefaultConfig = internal.DefaultConfig
)
