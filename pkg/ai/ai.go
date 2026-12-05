package ai

import internal "github.com/loudmumble/pry/internal/ai"

type (
	Message               = internal.Message
	StreamChunk           = internal.StreamChunk
	Provider              = internal.Provider
	ToolCapableProvider   = internal.ToolCapableProvider
	ToolDef               = internal.ToolDef
	NativeToolCall        = internal.NativeToolCall
	ToolResult            = internal.ToolResult
	ChatWithToolsResponse = internal.ChatWithToolsResponse
	ProviderConfig        = internal.ProviderConfig
	Config                = internal.Config
	Registry              = internal.Registry
	Agent                 = internal.Agent
	ToolExecutor          = internal.ToolExecutor
	ToolDeps              = internal.ToolDeps
	PayloadContext        = internal.PayloadContext
	InvestigationStep     = internal.InvestigationStep
	InvestigationResult   = internal.InvestigationResult
	InvestigationStatus   = internal.InvestigationStatus
	StepCallback          = internal.StepCallback
	TriageContext         = internal.TriageContext
	TriageResult          = internal.TriageResult
	ChainContext          = internal.ChainContext
	AttackChain           = internal.AttackChain
	RemediationContext    = internal.RemediationContext
	RemediationCode       = internal.RemediationCode
	WAFBypassContext      = internal.WAFBypassContext
	WAFBypass             = internal.WAFBypass
)

type ModelTraits = internal.ModelTraits

const (
	AutoModel        = internal.AutoModel
	RoleChat         = internal.RoleChat
	RoleOrchestrator = internal.RoleOrchestrator
	RoleCoder        = internal.RoleCoder
	RoleOracle       = internal.RoleOracle
	RoleSecurity     = internal.RoleSecurity
	RoleCritique     = internal.RoleCritique
)

type (
	TraceLogger         = internal.TraceLogger
	TraceSessionMeta    = internal.TraceSessionMeta
	TrafficIntelligence = internal.TrafficIntelligence
	EndpointInfo        = internal.EndpointInfo
	IntelFinding        = internal.IntelFinding
)

var (
	NewRegistry            = internal.NewRegistry
	DefaultConfig          = internal.DefaultConfig
	NewAgent               = internal.NewAgent
	BuildTools             = internal.BuildTools
	NewTraceLogger         = internal.NewTraceLogger
	NewTrafficIntelligence = internal.NewTrafficIntelligence
	GeneratePayloads       = internal.GeneratePayloads
	TriageFinding          = internal.TriageFinding
	DiscoverChains         = internal.DiscoverChains
	GenerateRemediation    = internal.GenerateRemediation
	GenerateWAFBypasses    = internal.GenerateWAFBypasses

	AutoModelFor        = internal.AutoModelFor
	ParseAutoModel      = internal.ParseAutoModel
	ParseModel          = internal.ParseModel
	ModelFamily         = internal.ModelFamily
	RankModels          = internal.RankModels
	PickModel           = internal.PickModel
	MatchModel          = internal.MatchModel
	IsChatModel         = internal.IsChatModel
	Unwrap              = internal.Unwrap
	MigrateLegacyModels = internal.MigrateLegacyModels
	NewOllamaProvider   = internal.NewOllamaProvider
	NewOpenAIProvider   = internal.NewOpenAIProvider
	NewLlamaCppProvider = internal.NewLlamaCppProvider
)
