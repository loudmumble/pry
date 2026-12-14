package crawler

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

// MaxPages counts the seed, so --pages 3 fetches three pages, not four.
func TestMaxPagesCountsTheSeed(t *testing.T) {
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		fmt.Fprint(w, `<a href="/a">a</a><a href="/b">b</a><a href="/c">c</a><a href="/d">d</a>`)
	}))
	defer ts.Close()

	c := New(CrawlConfig{Seeds: []string{ts.URL + "/"}, MaxDepth: 2, MaxPages: 3, Concurrency: 1, Timeout: 5 * time.Second})
	graph, err := c.Start(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	fetched := 0
	for _, n := range graph.Nodes {
		if n.Error == "" {
			fetched++
		}
	}
	if fetched != 3 {
		t.Fatalf("fetched %d pages, want 3", fetched)
	}
}
