package main

import (
	"net/http"
	"net/http/cookiejar"
	"net/url"
	"path/filepath"
	"testing"

	"github.com/loudmumble/pry/pkg/macro"
	"pry-gui/internal/extensions"
	"pry-gui/internal/marketplace"
)

func TestExtensionsToUpdate(t *testing.T) {
	installed := []*extensions.Extension{
		{ID: "a", Version: "1.0.0"},
		{ID: "b", Version: "2.0.0"},
		{ID: "c", Version: "1.0.0"},
	}
	market := []marketplace.MarketplaceItem{
		{ID: "a", Version: "1.1.0"}, // newer  → update
		{ID: "b", Version: "2.0.0"}, // same   → skip
		{ID: "d", Version: "9.0.0"}, // not installed → skip
		{ID: "c", Version: ""},      // no version → skip
	}

	upd := extensionsToUpdate(installed, market)
	if len(upd) != 1 {
		t.Fatalf("expected exactly 1 update, got %d: %+v", len(upd), upd)
	}
	if upd[0].ID != "a" || upd[0].Version != "1.1.0" {
		t.Errorf("expected update a@1.1.0, got %s@%s", upd[0].ID, upd[0].Version)
	}
}

func TestMacroCookieJarPersistence(t *testing.T) {
	path := filepath.Join(t.TempDir(), "jar.json")
	m := &macro.Macro{
		ID:    "m",
		Name:  "M",
		Steps: []macro.MacroStep{{Method: "GET", URL: "https://app.test/login"}},
	}
	u, _ := url.Parse("https://app.test/login")

	// Save: set a cookie for the macro's host, then persist.
	jar1, _ := cookiejar.New(nil)
	jar1.SetCookies(u, []*http.Cookie{{Name: "sid", Value: "abc123"}})
	saveMacroCookies(jar1, path, m)

	// Load into a fresh jar; the cookie must round-trip for the same host.
	jar2, _ := cookiejar.New(nil)
	loadMacroCookies(jar2, path, m)

	cs := jar2.Cookies(u)
	if len(cs) != 1 {
		t.Fatalf("expected 1 persisted cookie, got %d: %+v", len(cs), cs)
	}
	if cs[0].Name != "sid" || cs[0].Value != "abc123" {
		t.Errorf("cookie did not round-trip: %s=%s", cs[0].Name, cs[0].Value)
	}

	// A host not referenced by the macro must not receive the cookie.
	other, _ := url.Parse("https://other.test/")
	if got := jar2.Cookies(other); len(got) != 0 {
		t.Errorf("cookie leaked to unrelated host: %+v", got)
	}
}

func TestMacroStepURLs(t *testing.T) {
	m := &macro.Macro{Steps: []macro.MacroStep{
		{URL: "https://a.test/x"},
		{URL: "https://a.test/x"}, // duplicate → deduped
		{URL: "https://b.test/y"},
		{URL: ""},      // empty → skipped
		{URL: "::bad"}, // unparseable/no host → skipped
	}}
	urls := macroStepURLs(m)
	if len(urls) != 2 {
		t.Fatalf("expected 2 unique hosts, got %d: %v", len(urls), urls)
	}
}
