// Package project re-exports the internal project package for use by external modules (e.g., proteus-gui).
package project

import (
	internal "github.com/loudmumble/proteus/internal/project"
)

// Type aliases — identical to the internal types.
type (
	ProjectFile = internal.ProjectFile
	ProjectInfo = internal.ProjectInfo
)

// Constructor functions.
var (
	CreateProject = internal.CreateProject
	OpenProject   = internal.OpenProject
)
