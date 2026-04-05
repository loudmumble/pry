package ai

import internal "github.com/loudmumble/pry/internal/ai"

type (
	Message              = internal.Message
	StreamChunk          = internal.StreamChunk
	Provider             = internal.Provider
	ToolCapableProvider  = internal.ToolCapableProvider
	ToolDef              = internal.ToolDef
	NativeToolCall       = internal.NativeToolCall
	ToolResult           = internal.ToolResult
	ChatWithToolsResponse = internal.ChatWithToolsResponse
	ProviderConfig       = internal.ProviderConfig
	Config               = internal.Config
	Registry             = internal.Registry
	Agent                = internal.Agent
	ToolExecutor         = internal.ToolExecutor
	ToolDeps             = internal.ToolDeps
	PayloadContext       = internal.PayloadContext
	InvestigationStep    = internal.InvestigationStep
	InvestigationResult  = internal.InvestigationResult
	InvestigationStatus  = internal.InvestigationStatus
	StepCallback         = internal.StepCallback
)

type (
	TraceLogger      = internal.TraceLogger
	TraceSessionMeta = internal.TraceSessionMeta
)

var (
	NewRegistry    = internal.NewRegistry
	DefaultConfig  = internal.DefaultConfig
	NewAgent       = internal.NewAgent
	BuildTools         = internal.BuildTools
	NewTraceLogger     = internal.NewTraceLogger
	GeneratePayloads   = internal.GeneratePayloads
)
