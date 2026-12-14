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
	Proxy                       = internal.Proxy
	CA                          = internal.CA
	HistoryDB                   = internal.HistoryDB
	MatchReplaceEngine          = internal.MatchReplaceEngine
	MatchReplaceRule            = internal.MatchReplaceRule
	MatchReplaceTarget          = internal.MatchReplaceTarget
	Scope                       = internal.Scope
	RequestEntry                = internal.RequestEntry
	InterceptDecision           = internal.InterceptDecision
	InterceptAction             = internal.InterceptAction
	InterceptHandler            = internal.InterceptHandler
	InterceptFilter             = internal.InterceptFilter
	ResponseInterceptFilter     = internal.ResponseInterceptFilter
	Option                      = internal.Option
	HistoryFilter               = internal.HistoryFilter
	RepeatRequest               = internal.RepeatRequest
	RepeatResponse              = internal.RepeatResponse
	IntruderConfig              = internal.IntruderConfig
	IntruderResult              = internal.IntruderResult
	IntruderPosition            = internal.IntruderPosition
	SmartDecodeStep             = internal.SmartDecodeStep
	DiffResult                  = internal.DiffResult
	DiffEntry                   = internal.DiffEntry
	ByteDiffResult              = internal.ByteDiffResult
	ByteDiff                    = internal.ByteDiff
	FindingRow                  = internal.FindingRow
	RedirectHop                 = internal.RedirectHop
	PayloadProcessor            = internal.PayloadProcessor
	ProcessingRule              = internal.ProcessingRule
	PayloadGenerator            = internal.PayloadGenerator
	NumberGenerator             = internal.NumberGenerator
	DateGenerator               = internal.DateGenerator
	BruteForceGenerator         = internal.BruteForceGenerator
	UsernameGenerator           = internal.UsernameGenerator
	TransportFactoryConfig      = internal.TransportFactoryConfig
	NullPayloadGenerator        = internal.NullPayloadGenerator
	CharSubstitutionGenerator   = internal.CharSubstitutionGenerator
	CaseModificationGenerator   = internal.CaseModificationGenerator
	RuntimeFileGenerator        = internal.RuntimeFileGenerator
	CharacterFrobberGenerator   = internal.CharacterFrobberGenerator
	BitFlipperGenerator         = internal.BitFlipperGenerator
	CustomIteratorGenerator     = internal.CustomIteratorGenerator
	ECBBlockShufflerGenerator   = internal.ECBBlockShufflerGenerator
	ExtensionGeneratedGenerator = internal.ExtensionGeneratedGenerator
	CopyOtherPayloadGenerator   = internal.CopyOtherPayloadGenerator
	IllegalUnicodeGenerator     = internal.IllegalUnicodeGenerator
	GrepMatch                   = internal.GrepMatch
	GrepExtract                 = internal.GrepExtract
	PayloadCombination          = internal.PayloadCombination
	WSFrame                     = internal.WSFrame
	WSFrameAction               = internal.WSFrameAction
	WSInterceptDecision         = internal.WSInterceptDecision
	WSInterceptHandler          = internal.WSInterceptHandler
	ResponseInterceptDecision   = internal.ResponseInterceptDecision
	ResponseInterceptHandler    = internal.ResponseInterceptHandler
	HostOverride                = internal.HostOverride
	ClientCertRule              = internal.ClientCertRule
	DomRulesHandler             = internal.DomRulesHandler
	RequestModHandler           = internal.RequestModHandler
	ResponseModifications       = internal.ResponseModifications
	EngagementFinding           = internal.EngagementFinding
	WSIntruderConfig            = internal.WSIntruderConfig
	WSIntruderResult            = internal.WSIntruderResult
	WSSession                   = internal.WSSession
	WSSessionFrame              = internal.WSSessionFrame
	SSEEvent                    = internal.SSEEvent
	SavedFilter                 = internal.SavedFilter
	GRPCMessage                 = internal.GRPCMessage
	ProtoField                  = internal.ProtoField
)

const (
	ActionForward = internal.ActionForward
	ActionDrop    = internal.ActionDrop
	WSForward     = internal.WSForward
	WSDrop        = internal.WSDrop
)

// Constructor and factory functions
var (
	New                            = internal.New
	LoadOrCreateCA                 = internal.LoadOrCreateCA
	OpenHistoryDB                  = internal.OpenHistoryDB
	NewMatchReplaceEngine          = internal.NewMatchReplaceEngine
	DefaultMatchReplacePath        = internal.DefaultMatchReplacePath
	NewScope                       = internal.NewScope
	Repeat                         = internal.Repeat
	SendRawHTTP1                   = internal.SendRawHTTP1
	SendRawHTTP2                   = internal.SendRawHTTP2
	RunIntruder                    = internal.RunIntruder
	ExtractPositions               = internal.ExtractPositions
	Encode                         = internal.Encode
	Decode                         = internal.Decode
	SmartDecode                    = internal.SmartDecode
	Hash                           = internal.Hash
	HMAC                           = internal.HMAC
	JWTDecode                      = internal.JWTDecode
	JWTDecodeString                = internal.JWTDecodeString
	SupportedEncodings             = internal.SupportedEncodings
	SupportedHashAlgorithms        = internal.SupportedHashAlgorithms
	SupportedHMACAlgorithms        = internal.SupportedHMACAlgorithms
	DiffLines                      = internal.DiffLines
	DiffBytes                      = internal.DiffBytes
	NewNumberGenerator             = internal.NewNumberGenerator
	NewDateGenerator               = internal.NewDateGenerator
	NewBruteForceGenerator         = internal.NewBruteForceGenerator
	NewUsernameGenerator           = internal.NewUsernameGenerator
	NewNullPayloadGenerator        = internal.NewNullPayloadGenerator
	NewCharSubstitutionGenerator   = internal.NewCharSubstitutionGenerator
	NewCaseModificationGenerator   = internal.NewCaseModificationGenerator
	NewRuntimeFileGenerator        = internal.NewRuntimeFileGenerator
	NewCharacterFrobberGenerator   = internal.NewCharacterFrobberGenerator
	NewBitFlipperGenerator         = internal.NewBitFlipperGenerator
	NewCustomIteratorGenerator     = internal.NewCustomIteratorGenerator
	NewECBBlockShufflerGenerator   = internal.NewECBBlockShufflerGenerator
	NewExtensionGeneratedGenerator = internal.NewExtensionGeneratedGenerator
	NewCopyOtherPayloadGenerator   = internal.NewCopyOtherPayloadGenerator
	NewIllegalUnicodeGenerator     = internal.NewIllegalUnicodeGenerator
	GenerateCombinations           = internal.GenerateCombinations
	RunWSIntruder                  = internal.RunWSIntruder
	OpenWSSession                  = internal.OpenWSSession
	ErrWSSessionClosed             = internal.ErrWSSessionClosed
	SendToRepeater                 = internal.SendToRepeater
	SendToIntruder                 = internal.SendToIntruder
	SendToScanURL                  = internal.SendToScanURL
)

// Engagement tools
var (
	FindHTMLComments   = internal.FindHTMLComments
	FindInlineScripts  = internal.FindInlineScripts
	FindEmailAddresses = internal.FindEmailAddresses
	FindHiddenFields   = internal.FindHiddenFields
	FindPasswordFields = internal.FindPasswordFields
	FindExternalLinks  = internal.FindExternalLinks
	FindServerErrors   = internal.FindServerErrors
	FindAllEngagement  = internal.FindAllEngagement
)

// Option constructors
var (
	WithAddr                  = internal.WithAddr
	WithPort                  = internal.WithPort
	WithCA                    = internal.WithCA
	WithScope                 = internal.WithScope
	WithMatchReplace          = internal.WithMatchReplace
	WithHistoryDB             = internal.WithHistoryDB
	WithPassiveScan           = internal.WithPassiveScan
	WithAutoFuzz              = internal.WithAutoFuzz
	WithHTTP2                 = internal.WithHTTP2
	WithDomRules              = internal.WithDomRules
	WithUpstreamProxy         = internal.WithUpstreamProxy
	WithUpstreamProxyType     = internal.WithUpstreamProxyType
	WithTLSPassthrough        = internal.WithTLSPassthrough
	WithDialTimeout           = internal.WithDialTimeout
	WithMaxIdleConns          = internal.WithMaxIdleConns
	WithMaxIdleConnsPerHost   = internal.WithMaxIdleConnsPerHost
	WithDNSServer             = internal.WithDNSServer
	WithIdleConnTimeout       = internal.WithIdleConnTimeout
	WithStripRequestHeaders   = internal.WithStripRequestHeaders
	WithStripResponseHeaders  = internal.WithStripResponseHeaders
	WithClientCert            = internal.WithClientCert
	WithResponseModifications = internal.WithResponseModifications
	WithUpstreamTLSVerify     = internal.WithUpstreamTLSVerify
	WithLogger                = internal.WithLogger
	WithUpstreamCAs           = internal.WithUpstreamCAs
	WithInterceptor           = internal.WithInterceptor
	BuildHTTPTransport        = internal.BuildHTTPTransport
)
