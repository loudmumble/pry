package toolbridge

import (
	internal "github.com/loudmumble/pry/internal/toolbridge"
	"github.com/loudmumble/pry/internal/scanner"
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
