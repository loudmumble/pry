package scanner

import (
	internal "github.com/loudmumble/pry/internal/scanner"
)

type (
	Scanner           = internal.Scanner
	Finding           = internal.Finding
	Severity          = internal.Severity
	ScanProfile       = internal.ScanProfile
	GraphQLEndpoint   = internal.GraphQLEndpoint
	GraphQLSchema     = internal.GraphQLSchema
	GraphQLType       = internal.GraphQLType
	GraphQLField      = internal.GraphQLField
	GraphQLArg        = internal.GraphQLArg
	ExternalBridge    = internal.ExternalBridge
	AuthConfig        = internal.AuthConfig
	ScanProgress      = internal.ScanProgress
	ProgressCallback  = internal.ProgressCallback
	ScanConfig        = internal.ScanConfig
	ScanJob           = internal.ScanJob
	ScanResult        = internal.ScanResult
	ScanQueue         = internal.ScanQueue
	AuthzTester       = internal.AuthzTester
	AuthzResult       = internal.AuthzResult
	VerifyResult      = internal.VerifyResult
	InsertionPoint    = internal.InsertionPoint
	ParsedRequest     = internal.ParsedRequest
	RouteDeduplicator = internal.RouteDeduplicator
	HostBaseline      = internal.HostBaseline
)

var (
	New                    = internal.New
	GetProfiles            = internal.GetProfiles
	GetProfile             = internal.GetProfile
	GroupFindings          = internal.GroupFindings
	DeduplicateFindings    = internal.DeduplicateFindings
	GenerateCSRFPoC        = internal.GenerateCSRFPoC
	NewScanQueue           = internal.NewScanQueue
	DiffFindings           = internal.DiffFindings
	NormalizeRouteKey      = internal.NormalizeRouteKey
	NewRouteDeduplicator   = internal.NewRouteDeduplicator
	ComputeSoft404Baseline = internal.ComputeSoft404Baseline
	ParseRawRequest        = internal.ParseRawRequest
	ExtractInsertionPoints = internal.ExtractInsertionPoints
)
