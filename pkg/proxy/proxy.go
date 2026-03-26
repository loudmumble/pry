// Package proxy re-exports the internal proxy package for use by external modules (e.g., pry-gui).
package proxy

import (
	"github.com/loudmumble/pry/internal/config"
	internal "github.com/loudmumble/pry/internal/proxy"
)

// Default configuration values from internal config, re-exported for GUI module access.
const (
	DefaultProxyPort = config.DefaultProxyPort
	DefaultProxyAddr = config.DefaultProxyAddr
)

// Type aliases — these are identical to the internal types.
type (
	Proxy                     = internal.Proxy
	CA                        = internal.CA
	HistoryDB                 = internal.HistoryDB
	MatchReplaceEngine        = internal.MatchReplaceEngine
	MatchReplaceRule          = internal.MatchReplaceRule
	MatchReplaceTarget        = internal.MatchReplaceTarget
	Scope                     = internal.Scope
	RequestEntry              = internal.RequestEntry
	InterceptDecision         = internal.InterceptDecision
	InterceptAction           = internal.InterceptAction
	InterceptHandler          = internal.InterceptHandler
	Option                    = internal.Option
	HistoryFilter             = internal.HistoryFilter
	RepeatRequest             = internal.RepeatRequest
	RepeatResponse            = internal.RepeatResponse
	IntruderConfig            = internal.IntruderConfig
	IntruderResult            = internal.IntruderResult
	IntruderPosition          = internal.IntruderPosition
	SmartDecodeStep           = internal.SmartDecodeStep
	DiffResult                = internal.DiffResult
	DiffEntry                 = internal.DiffEntry
	FindingRow                = internal.FindingRow
	RedirectHop               = internal.RedirectHop
	PayloadProcessor          = internal.PayloadProcessor
	ProcessingRule            = internal.ProcessingRule
	PayloadGenerator          = internal.PayloadGenerator
	NumberGenerator           = internal.NumberGenerator
	DateGenerator             = internal.DateGenerator
	BruteForceGenerator       = internal.BruteForceGenerator
	UsernameGenerator         = internal.UsernameGenerator
	NullPayloadGenerator      = internal.NullPayloadGenerator
	GrepMatch                 = internal.GrepMatch
	GrepExtract               = internal.GrepExtract
	PayloadCombination        = internal.PayloadCombination
	WSFrame                   = internal.WSFrame
	WSFrameAction             = internal.WSFrameAction
	WSInterceptDecision       = internal.WSInterceptDecision
	WSInterceptHandler        = internal.WSInterceptHandler
	ResponseInterceptDecision = internal.ResponseInterceptDecision
	ResponseInterceptHandler  = internal.ResponseInterceptHandler
	DomRulesHandler           = internal.DomRulesHandler
)

const (
	ActionForward = internal.ActionForward
	ActionDrop    = internal.ActionDrop
	WSForward     = internal.WSForward
	WSDrop        = internal.WSDrop
)

// Constructor and factory functions
var (
	New                     = internal.New
	LoadOrCreateCA          = internal.LoadOrCreateCA
	OpenHistoryDB           = internal.OpenHistoryDB
	NewMatchReplaceEngine   = internal.NewMatchReplaceEngine
	NewScope                = internal.NewScope
	Repeat                  = internal.Repeat
	RunIntruder             = internal.RunIntruder
	ExtractPositions        = internal.ExtractPositions
	Encode                  = internal.Encode
	Decode                  = internal.Decode
	SmartDecode             = internal.SmartDecode
	Hash                    = internal.Hash
	HMAC                    = internal.HMAC
	JWTDecode               = internal.JWTDecode
	JWTDecodeString         = internal.JWTDecodeString
	DiffLines               = internal.DiffLines
	NewNumberGenerator      = internal.NewNumberGenerator
	NewDateGenerator        = internal.NewDateGenerator
	NewBruteForceGenerator  = internal.NewBruteForceGenerator
	NewUsernameGenerator    = internal.NewUsernameGenerator
	NewNullPayloadGenerator = internal.NewNullPayloadGenerator
	GenerateCombinations    = internal.GenerateCombinations
)

// Option constructors
var (
	WithAddr         = internal.WithAddr
	WithPort         = internal.WithPort
	WithCA           = internal.WithCA
	WithScope        = internal.WithScope
	WithMatchReplace = internal.WithMatchReplace
	WithHistoryDB    = internal.WithHistoryDB
	WithPassiveScan  = internal.WithPassiveScan
	WithAutoFuzz     = internal.WithAutoFuzz
	WithHTTP2        = internal.WithHTTP2
	WithDomRules     = internal.WithDomRules
)
