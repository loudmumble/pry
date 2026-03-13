// Package proxy re-exports the internal proxy package for use by external modules (e.g., proteus-gui).
package proxy

import (
	"github.com/loudmumble/proteus/internal/config"
	internal "github.com/loudmumble/proteus/internal/proxy"
)

// Default configuration values from internal config, re-exported for GUI module access.
const (
	DefaultProxyPort = config.DefaultProxyPort
	DefaultProxyAddr = config.DefaultProxyAddr
)

// Type aliases — these are identical to the internal types.
type (
	Proxy              = internal.Proxy
	CA                 = internal.CA
	HistoryDB          = internal.HistoryDB
	MatchReplaceEngine = internal.MatchReplaceEngine
	MatchReplaceRule   = internal.MatchReplaceRule
	MatchReplaceTarget = internal.MatchReplaceTarget
	Scope              = internal.Scope
	RequestEntry       = internal.RequestEntry
	InterceptDecision  = internal.InterceptDecision
	InterceptAction    = internal.InterceptAction
	InterceptHandler   = internal.InterceptHandler
	Option             = internal.Option
	HistoryFilter      = internal.HistoryFilter
	RepeatRequest      = internal.RepeatRequest
	RepeatResponse     = internal.RepeatResponse
	IntruderConfig     = internal.IntruderConfig
	IntruderResult     = internal.IntruderResult
	IntruderPosition   = internal.IntruderPosition
	SmartDecodeStep    = internal.SmartDecodeStep
	DiffResult         = internal.DiffResult
	DiffEntry          = internal.DiffEntry
	FindingRow         = internal.FindingRow
)

// Constants
const (
	ActionForward = internal.ActionForward
	ActionDrop    = internal.ActionDrop
)

// Constructor and factory functions
var (
	New                   = internal.New
	LoadOrCreateCA        = internal.LoadOrCreateCA
	OpenHistoryDB         = internal.OpenHistoryDB
	NewMatchReplaceEngine = internal.NewMatchReplaceEngine
	NewScope              = internal.NewScope
	Repeat                = internal.Repeat
	RunIntruder           = internal.RunIntruder
	ExtractPositions      = internal.ExtractPositions
	Encode                = internal.Encode
	Decode                = internal.Decode
	SmartDecode           = internal.SmartDecode
	Hash                  = internal.Hash
	DiffLines             = internal.DiffLines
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
)
