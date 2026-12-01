package extensions

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// WatchDirs polls the given directories at interval and hot-reloads any .js
// extension whose modification time changes. Calls onReload(path, err) after
// each reload attempt. Stops cleanly when ctx is cancelled.
func (r *ExtensionRegistry) WatchDirs(ctx context.Context, dirs []string, interval time.Duration, onReload func(path string, err error)) {
	if interval <= 0 {
		interval = 2 * time.Second
	}

	mtimes := make(map[string]time.Time)
	scan := func(initial bool) {
		for _, dir := range dirs {
			entries, err := os.ReadDir(dir)
			if err != nil {
				continue
			}
			for _, e := range entries {
				if e.IsDir() || !strings.HasSuffix(strings.ToLower(e.Name()), ".js") {
					continue
				}
				full := filepath.Join(dir, e.Name())
				info, err := e.Info()
				if err != nil {
					continue
				}
				mod := info.ModTime()
				prev, seen := mtimes[full]
				mtimes[full] = mod
				if !initial && (!seen || mod.After(prev)) {
					err := r.Load(full)
					if onReload != nil {
						onReload(full, err)
					}
				}
			}
		}
	}

	scan(true)
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			scan(false)
		}
	}
}
