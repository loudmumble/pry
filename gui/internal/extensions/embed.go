package extensions

import "embed"

//go:embed defaults/*.js
var DefaultExtensions embed.FS
