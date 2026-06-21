// Package marketplace provides the extension catalog.
// The built-in catalog is embedded at compile time from catalog.json.
// An optional remote registry URL (PRY_EXTENSIONS_URL) can override or supplement it.
package marketplace

import (
	"embed"
	"encoding/json"
	"fmt"
	"io"
	"io/fs"
	"net/http"
	"os"
	"path/filepath"
	"sync"
	"time"
)

//go:embed catalog.json
var embeddedCatalog []byte

// MarketplaceItem represents an extension available in the marketplace.
type MarketplaceItem struct {
	ID          string   `json:"id"`
	Name        string   `json:"name"`
	Description string   `json:"description"`
	Author      string   `json:"author"`
	Version     string   `json:"version"`
	URL         string   `json:"url"`
	Tags        []string `json:"tags"`
	Downloads   int      `json:"downloads"`
	Stars       int      `json:"stars"`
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
	url := os.Getenv("PRY_EXTENSIONS_URL")
	if url == "" {
		url = os.Getenv("PROTEUS_EXTENSIONS_URL") // legacy compat
	}
	return &Client{
		remoteURL:  url,
		embeddedFS: embedded,
		httpClient: &http.Client{
			Timeout: 10 * time.Second,
		},
	}
}

// SetRemoteURL overrides the remote registry URL (e.g. from the
// extensions_marketplace_url setting). Empty restores embedded-only mode.
func (c *Client) SetRemoteURL(url string) {
	c.remoteURL = url
}

// GetItems returns the extension catalog.
// Uses the embedded catalog unless PRY_EXTENSIONS_URL is set, in which case it fetches remotely.
func (c *Client) GetItems() ([]MarketplaceItem, error) {
	if c.remoteURL == "" {
		return c.getEmbeddedItems()
	}

	c.mu.Lock()
	defer c.mu.Unlock()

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
	if item.URL == "" {
		return "", fmt.Errorf("extension %s has no download URL", item.ID)
	}

	// Try embedded defaults first (self-contained for air-gapped use)
	if c.embeddedFS != nil {
		embeddedPath := "defaults/" + item.ID + ".js"
		if data, err := fs.ReadFile(c.embeddedFS, embeddedPath); err == nil {
			if err := os.MkdirAll(destDir, 0755); err != nil {
				return "", fmt.Errorf("create dest dir: %w", err)
			}
			filename := item.ID + ".js"
			destPath := filepath.Join(destDir, filename)
			if err := os.WriteFile(destPath, data, 0644); err != nil {
				return "", fmt.Errorf("write extension file: %w", err)
			}
			return destPath, nil
		}
	}

	if err := os.MkdirAll(destDir, 0755); err != nil {
		return "", fmt.Errorf("create dest dir: %w", err)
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

	filename := item.ID + ".js"
	destPath := filepath.Join(destDir, filename)
	if err := os.WriteFile(destPath, data, 0644); err != nil {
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
	return c.remoteURL != ""
}
