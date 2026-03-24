package ai

import internal "github.com/loudmumble/pry/internal/ai"

type (
	Message             = internal.Message
	StreamChunk         = internal.StreamChunk
	Provider            = internal.Provider
	ProviderConfig      = internal.ProviderConfig
	Config              = internal.Config
	Registry            = internal.Registry
	Agent               = internal.Agent
	ToolExecutor        = internal.ToolExecutor
	ToolDeps            = internal.ToolDeps
	InvestigationStep   = internal.InvestigationStep
	InvestigationResult = internal.InvestigationResult
	InvestigationStatus = internal.InvestigationStatus
	StepCallback        = internal.StepCallback
)

var (
	NewRegistry   = internal.NewRegistry
	DefaultConfig = internal.DefaultConfig
	NewAgent      = internal.NewAgent
	BuildTools    = internal.BuildTools
)
