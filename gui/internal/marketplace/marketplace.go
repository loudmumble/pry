// Package marketplace implements an extension marketplace client
// that fetches extensions from a GitLab registry.
package marketplace

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"time"
)

const defaultManifestURL = "https://gitlab.loudmumble.com/loudmumble/pry-extensions/-/raw/main/marketplace.json"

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

// Client is the marketplace API client.
type Client struct {
	manifestURL string
	httpClient  *http.Client
	cachedItems []MarketplaceItem
	lastFetch   time.Time
}

// NewClient creates a new marketplace client.
// Uses PRY_EXTENSIONS_URL (or legacy PROTEUS_EXTENSIONS_URL) env var if set, otherwise the default GitLab URL.
func NewClient() *Client {
	url := os.Getenv("PRY_EXTENSIONS_URL")
	if url == "" {
		url = os.Getenv("PROTEUS_EXTENSIONS_URL") // legacy compat
	}
	if url == "" {
		url = defaultManifestURL
	}
	return &Client{
		manifestURL: url,
		httpClient: &http.Client{
			Timeout: 10 * time.Second,
		},
	}
}

// GetItems fetches the list of available marketplace extensions.
// Results are cached for 5 minutes. Returns an error if the registry is unreachable.
func (c *Client) GetItems() ([]MarketplaceItem, error) {
	if len(c.cachedItems) > 0 && time.Since(c.lastFetch) < 5*time.Minute {
		return c.cachedItems, nil
	}

	items, err := c.fetchManifest()
	if err != nil {
		// Return cached items if available, otherwise a clear error
		if len(c.cachedItems) > 0 {
			return c.cachedItems, nil
		}
		return nil, fmt.Errorf("extensions registry unreachable — set PRY_EXTENSIONS_URL to configure: %w", err)
	}

	c.cachedItems = items
	c.lastFetch = time.Now()
	return items, nil
}

// DownloadItem downloads an extension .js file from the marketplace.
func (c *Client) DownloadItem(item MarketplaceItem, destDir string) (string, error) {
	if item.URL == "" {
		return "", fmt.Errorf("extension %s has no download URL", item.ID)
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

func (c *Client) fetchManifest() ([]MarketplaceItem, error) {
	resp, err := c.httpClient.Get(c.manifestURL)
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
	return os.Getenv("PRY_EXTENSIONS_URL") != "" || os.Getenv("PROTEUS_EXTENSIONS_URL") != ""
}
