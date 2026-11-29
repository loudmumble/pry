package main

import (
	"embed"
	"os"
	"runtime"

	"github.com/wailsapp/wails/v2"
	"github.com/wailsapp/wails/v2/pkg/options"
	"github.com/wailsapp/wails/v2/pkg/options/assetserver"
	"github.com/wailsapp/wails/v2/pkg/options/linux"
)

//go:embed all:frontend/dist
var assets embed.FS

//go:embed build/appicon.png
var icon []byte

func main() {
	// Fix WebKit2GTK GPU crash on Linux systems without DRI3/DRM access
	// (common on Kali as root, VMs, and headless environments).
	// See: https://github.com/wailsapp/wails/issues/2977
	// See: https://github.com/wailsapp/wails/issues/4985
	if runtime.GOOS == "linux" {
		os.Setenv("WEBKIT_DISABLE_DMABUF_RENDERER", "1")
		os.Setenv("NO_AT_BRIDGE", "1")
	}

	app := NewApp()

	err := wails.Run(&options.App{
		Title:     "Pry",
		Width:     1600,
		Height:    1000,
		MinWidth:  1200,
		MinHeight: 700,
		AssetServer: &assetserver.Options{
			Assets: assets,
			// Serves the DOM Editor's page assets through the proxy
			// (see domfetch.go); everything else comes from Assets.
			Handler: app.domAssetHandler(),
		},
		BackgroundColour: &options.RGBA{R: 26, G: 26, B: 46, A: 1},
		OnStartup:        app.startup,
		OnShutdown:       app.shutdown,
		Linux: &linux.Options{
			Icon:             icon,
			WebviewGpuPolicy: linux.WebviewGpuPolicyNever,
			ProgramName:      "pry-gui",
		},
		Bind: []interface{}{
			app,
		},
	})

	if err != nil {
		println("Error:", err.Error())
	}
}
