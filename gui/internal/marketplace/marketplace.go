// Package marketplace provides the extension catalog.
// The built-in catalog is embedded at compile time from catalog.json.
// An optional remote registry URL (PRY_EXTENSIONS_URL) can override or supplement it.
package marketplace

import (
	"crypto/sha256"
	"embed"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"io/fs"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"time"
)

//go:embed catalog.json
var embeddedCatalog []byte

// MarketplaceItem represents an extension available in the marketplace.
type MarketplaceItem struct {
	ID          string `json:"id"`
	Name        string `json:"name"`
	Description string `json:"description"`
	Author      string `json:"author"`
	Version     string `json:"version"`
	URL         string `json:"url"`
	// SHA256 is the hex digest of the script; when set, a download that does
	// not match it is refused.
	SHA256    string   `json:"sha256,omitempty"`
	Tags      []string `json:"tags"`
	Downloads int      `json:"downloads"`
	Stars     int      `json:"stars"`
}

// Manifest represents the marketplace JSON manifest.
type Manifest struct {
	Version    string            `json:"version"`
	Extensions []MarketplaceItem `json:"extensions"`
}

// Client is the marketplace catalog client.
type Client struct {
	mu          sync.Mutex
	remoteURL   string
	httpClient  *http.Client
	cachedItems []MarketplaceItem
	lastFetch   time.Time
	embeddedFS  *embed.FS
}

// NewClient creates a new marketplace client.
// Uses the embedded catalog by default. If PRY_EXTENSIONS_URL is set, fetches from that URL instead.
// Pass an embed.FS to enable air-gapped installation of built-in extensions without HTTP requests.
func NewClient(embedded *embed.FS) *Client {
	return &Client{
		remoteURL:  os.Getenv("PRY_EXTENSIONS_URL"),
		embeddedFS: embedded,
		httpClient: &http.Client{
			Timeout: 10 * time.Second,
			CheckRedirect: func(req *http.Request, via []*http.Request) error {
				if len(via) >= 10 {
					return fmt.Errorf("too many redirects")
				}
				return checkDownloadURL(req.URL.String())
			},
		},
	}
}

// SetRemoteURL overrides the remote registry URL (e.g. from the
// extensions_marketplace_url setting). Empty restores embedded-only mode.
func (c *Client) SetRemoteURL(u string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.remoteURL = u
	c.cachedItems = nil
	c.lastFetch = time.Time{}
}

// GetItems returns the extension catalog.
// Uses the embedded catalog unless PRY_EXTENSIONS_URL is set, in which case it fetches remotely.
func (c *Client) GetItems() ([]MarketplaceItem, error) {
	c.mu.Lock()
	defer c.mu.Unlock()

	if c.remoteURL == "" {
		return c.getEmbeddedItems()
	}

	// Remote URL configured — fetch with caching
	if len(c.cachedItems) > 0 && time.Since(c.lastFetch) < 5*time.Minute {
		return c.cachedItems, nil
	}

	items, err := c.fetchRemoteManifest()
	if err != nil {
		// Fall back to cached or embedded
		if len(c.cachedItems) > 0 {
			return c.cachedItems, nil
		}
		return c.getEmbeddedItems()
	}

	c.cachedItems = items
	c.lastFetch = time.Now()
	return items, nil
}

// DownloadItem downloads an extension .js file from a URL, or copies it from
// the embedded defaults if no URL is set.
func (c *Client) DownloadItem(item MarketplaceItem, destDir string) (string, error) {
	// The ID becomes a file name: a manifest must not be able to write
	// outside the extensions directory ("../../.bashrc").
	if !validItemID.MatchString(item.ID) {
		return "", fmt.Errorf("invalid extension id %q", item.ID)
	}

	// Try embedded defaults first (self-contained for air-gapped use)
	if c.embeddedFS != nil {
		embeddedPath := "defaults/" + item.ID + ".js"
		if data, err := fs.ReadFile(c.embeddedFS, embeddedPath); err == nil {
			if err := os.MkdirAll(destDir, 0700); err != nil {
				return "", fmt.Errorf("create dest dir: %w", err)
			}
			filename := item.ID + ".js"
			destPath := filepath.Join(destDir, filename)
			if err := os.WriteFile(destPath, data, 0600); err != nil {
				return "", fmt.Errorf("write extension file: %w", err)
			}
			return destPath, nil
		}
	}

	if item.URL == "" {
		return "", fmt.Errorf("extension %s has no download URL", item.ID)
	}

	if err := os.MkdirAll(destDir, 0700); err != nil {
		return "", fmt.Errorf("create dest dir: %w", err)
	}

	if err := checkDownloadURL(item.URL); err != nil {
		return "", err
	}
	resp, err := c.httpClient.Get(item.URL)
	if err != nil {
		return "", fmt.Errorf("download extension: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("download returned status %d", resp.StatusCode)
	}

	data, err := io.ReadAll(io.LimitReader(resp.Body, 10<<20)) // 10MB limit
	if err != nil {
		return "", fmt.Errorf("read extension body: %w", err)
	}
	if item.SHA256 != "" {
		sum := sha256.Sum256(data)
		if !strings.EqualFold(hex.EncodeToString(sum[:]), strings.TrimSpace(item.SHA256)) {
			return "", fmt.Errorf("extension %s: download does not match the catalog's sha256", item.ID)
		}
	}

	filename := item.ID + ".js"
	destPath := filepath.Join(destDir, filename)
	if err := os.WriteFile(destPath, data, 0600); err != nil {
		return "", fmt.Errorf("write extension file: %w", err)
	}

	return destPath, nil
}

func (c *Client) getEmbeddedItems() ([]MarketplaceItem, error) {
	var manifest Manifest
	if err := json.Unmarshal(embeddedCatalog, &manifest); err != nil {
		return nil, fmt.Errorf("parse embedded catalog: %w", err)
	}
	return manifest.Extensions, nil
}

func (c *Client) fetchRemoteManifest() ([]MarketplaceItem, error) {
	if err := checkDownloadURL(c.remoteURL); err != nil {
		return nil, err
	}
	resp, err := c.httpClient.Get(c.remoteURL)
	if err != nil {
		return nil, fmt.Errorf("fetch manifest: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("manifest returned status %d", resp.StatusCode)
	}

	data, err := io.ReadAll(io.LimitReader(resp.Body, 5<<20)) // 5MB limit
	if err != nil {
		return nil, fmt.Errorf("read manifest: %w", err)
	}

	var manifest Manifest
	if err := json.Unmarshal(data, &manifest); err != nil {
		return nil, fmt.Errorf("parse manifest: %w", err)
	}

	return manifest.Extensions, nil
}

// RegistryConfigured reports whether a custom extensions registry URL is set.
func (c *Client) RegistryConfigured() bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.remoteURL != ""
}

var validItemID = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.-]{0,99}$`)

// checkDownloadURL allows https, and plain http only to this machine (a local
// catalog during development). Extensions run with access to proxy history,
// so they must not be fetched over a connection anyone on the path can alter.
func checkDownloadURL(raw string) error {
	u, err := url.Parse(raw)
	if err != nil {
		return fmt.Errorf("extension URL: %w", err)
	}
	switch u.Scheme {
	case "https":
		return nil
	case "http":
		if h := u.Hostname(); h == "localhost" || net.ParseIP(h) != nil && net.ParseIP(h).IsLoopback() {
			return nil
		}
	}
	return fmt.Errorf("extension URL must use https: %s", raw)
}
