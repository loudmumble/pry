package scanner

import (
	internal "github.com/loudmumble/pry/internal/scanner"
)

type (
	Scanner         = internal.Scanner
	Finding         = internal.Finding
	Severity        = internal.Severity
	ScanProfile     = internal.ScanProfile
	GraphQLEndpoint = internal.GraphQLEndpoint
	GraphQLSchema   = internal.GraphQLSchema
	GraphQLType     = internal.GraphQLType
	GraphQLField    = internal.GraphQLField
	GraphQLArg      = internal.GraphQLArg
	ExternalBridge  = internal.ExternalBridge
)

var (
	New                  = internal.New
	GetProfiles          = internal.GetProfiles
	GetProfile           = internal.GetProfile
	GroupFindings        = internal.GroupFindings
	DeduplicateFindings  = internal.DeduplicateFindings
	GenerateCSRFPoC      = internal.GenerateCSRFPoC
)
