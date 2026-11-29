package extensions

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io/fs"
	"os"
	"strings"
	"testing"
)

// TestCatalogMatchesBundledExtensions keeps marketplace/catalog.json in step
// with the bundled scripts. A version mismatch makes auto-update download the
// same extension on every start; a missing entry hides it from the marketplace.
func TestCatalogMatchesBundledExtensions(t *testing.T) {
	raw, err := os.ReadFile("../marketplace/catalog.json")
	if err != nil {
		t.Fatal(err)
	}
	var catalog struct {
		Extensions []struct {
			ID, Name, Version, URL, Description string
			SHA256                              string `json:"sha256"`
		} `json:"extensions"`
	}
	if err := json.Unmarshal(raw, &catalog); err != nil {
		t.Fatal(err)
	}
	byID := map[string]int{}
	for i, item := range catalog.Extensions {
		if _, dup := byID[item.ID]; dup {
			t.Errorf("catalog lists %s twice", item.ID)
		}
		byID[item.ID] = i
		if !strings.HasPrefix(item.URL, "https://") || !strings.HasSuffix(item.URL, "/"+item.ID+".js") {
			t.Errorf("%s: download URL %q does not point at %s.js", item.ID, item.URL, item.ID)
		}
	}

	entries, err := fs.ReadDir(DefaultExtensions, "defaults")
	if err != nil {
		t.Fatal(err)
	}
	api := NewExtensionAPI()
	seen := map[string]bool{}
	for _, entry := range entries {
		id := strings.TrimSuffix(entry.Name(), ".js")
		seen[id] = true
		src, _ := fs.ReadFile(DefaultExtensions, "defaults/"+entry.Name())
		ext, err := LoadExtensionFromSource(entry.Name(), src, api)
		if err != nil {
			t.Errorf("%s: %v", id, err)
			continue
		}
		i, ok := byID[id]
		if !ok {
			t.Errorf("%s is bundled but missing from the catalog", id)
			continue
		}
		item := catalog.Extensions[i]
		// Pry refuses a marketplace download whose digest does not match,
		// so a stale hash would make the extension uninstallable.
		sum := sha256.Sum256(src)
		if got := hex.EncodeToString(sum[:]); item.SHA256 != got {
			t.Errorf("%s: catalog sha256 %q, bundled script is %s", id, item.SHA256, got)
		}
		if item.Version != ext.Version {
			t.Errorf("%s: catalog version %q, script version %q", id, item.Version, ext.Version)
		}
		if item.Name != ext.Name {
			t.Errorf("%s: catalog name %q, script name %q", id, item.Name, ext.Name)
		}
	}
	for id := range byID {
		if !seen[id] {
			t.Errorf("catalog lists %s but no such bundled extension exists", id)
		}
	}
}
