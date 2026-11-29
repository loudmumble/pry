package toolbridge

import (
	"github.com/loudmumble/pry/internal/scanner"
	internal "github.com/loudmumble/pry/internal/toolbridge"
)

type (
	Bridge = internal.Bridge
)

var (
	All = internal.All
	Run = internal.Run
)

// Ensure scanner.Finding is accessible
var _ scanner.Finding
