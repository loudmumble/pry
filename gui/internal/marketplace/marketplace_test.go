package marketplace

import (
	"crypto/sha256"
	"encoding/hex"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
)

func TestDownloadItemRejectsUnsafeIDs(t *testing.T) {
	c := NewClient(nil)
	for _, id := range []string{"", "../evil", "a/b", `a\b`, ".hidden", "x\x00y"} {
		if _, err := c.DownloadItem(MarketplaceItem{ID: id, URL: "https://example.com/x.js"}, t.TempDir()); err == nil {
			t.Errorf("id %q accepted", id)
		}
	}
}

func TestCheckDownloadURL(t *testing.T) {
	ok := []string{"https://example.com/a.js", "http://127.0.0.1:8080/a.js", "http://localhost/a.js", "http://[::1]/a.js"}
	bad := []string{"http://example.com/a.js", "file:///etc/passwd", "ftp://x/y", "javascript:alert(1)"}
	for _, u := range ok {
		if err := checkDownloadURL(u); err != nil {
			t.Errorf("%s rejected: %v", u, err)
		}
	}
	for _, u := range bad {
		if checkDownloadURL(u) == nil {
			t.Errorf("%s accepted", u)
		}
	}
}

func TestDownloadItemVerifiesSHA256(t *testing.T) {
	body := []byte("// ext\n")
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.Write(body) }))
	defer srv.Close()
	c := NewClient(nil)
	dir := t.TempDir()

	if _, err := c.DownloadItem(MarketplaceItem{ID: "x", URL: srv.URL, SHA256: "00"}, dir); err == nil {
		t.Fatal("mismatched digest accepted")
	}
	if _, err := os.Stat(filepath.Join(dir, "x.js")); err == nil {
		t.Fatal("file written despite digest mismatch")
	}
	sum := sha256.Sum256(body)
	p, err := c.DownloadItem(MarketplaceItem{ID: "x", URL: srv.URL, SHA256: hex.EncodeToString(sum[:])}, dir)
	if err != nil {
		t.Fatal(err)
	}
	if got, _ := os.ReadFile(p); string(got) != string(body) {
		t.Fatalf("got %q", got)
	}
}
