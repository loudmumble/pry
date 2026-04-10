// Package targets re-exports the internal targets package for GUI access.
package targets

import internal "github.com/loudmumble/pry/internal/targets"

type (
	TargetType     = internal.TargetType
	Target         = internal.Target
	ScopeConfig    = internal.ScopeConfig
	AuthProfile    = internal.AuthProfile
	PlatformInfo   = internal.PlatformInfo
	TargetStore    = internal.TargetStore
	DockerManager  = internal.DockerManager
	RunningTarget  = internal.RunningTarget
)

const (
	TargetWeb    = internal.TargetWeb
	TargetAPI    = internal.TargetAPI
	TargetMobile = internal.TargetMobile
	TargetSource = internal.TargetSource
	TargetDocker = internal.TargetDocker
)

var (
	OpenStore          = internal.OpenStore
	NewDockerManager   = internal.NewDockerManager
)
