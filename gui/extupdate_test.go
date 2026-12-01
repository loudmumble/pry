package main

import (
	"testing"

	"pry-gui/internal/extensions"
	"pry-gui/internal/marketplace"
)

func TestExtensionsToUpdateCatalog(t *testing.T) {
	market := []marketplace.MarketplaceItem{
		{ID: "jwt_editor", Version: "3.1.0"},
		{ID: "waf_detect", Version: "2.0.0"},
		{ID: "third_party", Version: "1.2.0"},
	}
	installed := []*extensions.Extension{
		{ID: "/home/u/.pry/extensions/jwt_editor.js", Version: "3.0.0"},  // older: update
		{ID: "/home/u/.pry/extensions/waf_detect.js", Version: "2.0.0"},  // current
		{ID: "/home/u/.pry/extensions/third_party.js", Version: "1.0.0"}, // older: update
		{ID: "jwt_editor.js", Version: "1.0.0", Builtin: true},           // bundled: never
		{ID: "/home/u/.pry/extensions/local_only.js", Version: "0.1.0"},  // not in catalog
	}
	got := extensionsToUpdate(installed, market)
	if len(got) != 2 || got[0].ID != "jwt_editor" || got[1].ID != "third_party" {
		t.Fatalf("got %+v, want jwt_editor and third_party", got)
	}
}
