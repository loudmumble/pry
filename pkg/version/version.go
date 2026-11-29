// Package version exposes the build version to the GUI module.
package version

import "github.com/loudmumble/pry/internal/config"

// String returns the version injected at build time (from the VERSION file).
func String() string { return config.Version }
