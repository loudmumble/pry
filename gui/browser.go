package main

import (
	"fmt"
	"net"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/go-rod/rod/lib/launcher"
)

// The proxied browser: a Chrome/Chromium window with its own profile whose
// traffic goes through Pry's proxy, the way Burp's embedded browser works.
// Every request the page makes — documents, scripts, XHR, WebSockets — is
// captured, intercepted and logged like any other proxied traffic.

// browserProfileDir is the dedicated profile, kept apart from the user's own
// browser so the relaxed certificate handling below never touches it.
func browserProfileDir() (string, error) {
	home, err := os.UserHomeDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(home, ".pry", "browser-profile"), nil
}

// browserStartURL accepts only http(s) URLs (or about:blank). Anything else is
// refused: the URL is passed to the browser on its command line, and a value
// starting with "--" would be read as a browser flag.
func browserStartURL(raw string) (string, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" || raw == "about:blank" {
		return "about:blank", nil
	}
	if strings.HasPrefix(raw, "-") {
		return "", fmt.Errorf("not a URL: %q", raw)
	}
	if !strings.Contains(raw, "://") {
		raw = "https://" + raw
	}
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" || (u.Scheme != "http" && u.Scheme != "https") || !validBrowserHost(u.Hostname()) {
		return "", fmt.Errorf("only http and https URLs can be opened in the proxy browser: %q", raw)
	}
	return u.String(), nil
}

func validBrowserHost(h string) bool {
	if h == "" || strings.HasPrefix(h, "-") {
		return false
	}
	for _, r := range h {
		if !(r == '.' || r == '-' || r == '_' || r == ':' || r >= '0' && r <= '9' || r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r > 127) {
			return false
		}
	}
	return true
}

// browserArgs builds the command line for a proxied browser session.
// --ignore-certificate-errors applies to this throwaway profile only; it lets
// the browser accept the certificates Pry's proxy issues without installing
// Pry's CA in the system trust store.
func browserArgs(proxyHostPort, profileDir, startURL string) []string {
	return []string{
		"--proxy-server=http://" + proxyHostPort,
		// Send loopback traffic through the proxy too (Chrome bypasses it by default).
		"--proxy-bypass-list=<-loopback>",
		"--user-data-dir=" + profileDir,
		"--ignore-certificate-errors",
		"--no-first-run",
		"--no-default-browser-check",
		"--disable-background-networking",
		"--disable-component-update",
		"--disable-sync",
		"--new-window",
		startURL,
	}
}

// proxyDialAddr is where a local browser reaches the proxy: a wildcard listen
// address is dialled on loopback.
func proxyDialAddr(addr string, port int) string {
	switch addr {
	case "", "0.0.0.0", "::", "[::]":
		addr = "127.0.0.1"
	}
	return net.JoinHostPort(strings.Trim(addr, "[]"), strconv.Itoa(port))
}

// LaunchBrowser opens startURL in a Chrome/Chromium window whose traffic goes
// through Pry's proxy. The proxy must be running.
func (a *App) LaunchBrowser(startURL string) error {
	target, err := browserStartURL(startURL)
	if err != nil {
		return err
	}
	a.mu.RLock()
	p := a.proxyInst
	a.mu.RUnlock()
	if p == nil || !p.Running() {
		return fmt.Errorf("start the proxy first: the browser sends its traffic through it")
	}
	bin, ok := launcher.LookPath()
	if !ok {
		return fmt.Errorf("no Chrome or Chromium found — install chromium (./install.sh does this) and try again")
	}
	profile, err := browserProfileDir()
	if err != nil {
		return err
	}
	if err := os.MkdirAll(profile, 0o700); err != nil {
		return fmt.Errorf("browser profile: %w", err)
	}
	cmd := exec.Command(bin, browserArgs(proxyDialAddr(p.Addr(), p.Port()), profile, target)...)
	if err := cmd.Start(); err != nil {
		return fmt.Errorf("start browser: %w", err)
	}
	// Reap the process when the window closes; it is not tied to Pry's lifetime.
	go func() { _ = cmd.Wait() }()
	return nil
}

// NavigateBrowser opens url in the proxied browser (kept for MCP and
// extension callers that use the older name).
func (a *App) NavigateBrowser(url string) error {
	return a.LaunchBrowser(url)
}
