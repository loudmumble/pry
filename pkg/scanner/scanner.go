package scanner

import (
	internal "github.com/loudmumble/proteus/internal/scanner"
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
)

var (
	New         = internal.New
	GetProfiles = internal.GetProfiles
	GetProfile  = internal.GetProfile
)
