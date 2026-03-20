package crawler

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"
)

// testServer creates an httptest server with a mux serving the given pages.
func testServer(pages map[string]string) *httptest.Server {
	mux := http.NewServeMux()
	for path, body := range pages {
		body := body // capture
		mux.HandleFunc(path, func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			w.WriteHeader(http.StatusOK)
			fmt.Fprint(w, body)
		})
	}
	return httptest.NewServer(mux)
}

func TestCrawlBasicLinks(t *testing.T) {
	pages := map[string]string{
		"/": `<html><body>
			<a href="/page1">Page 1</a>
			<a href="/page2">Page 2</a>
		</body></html>`,
		"/page1": `<html><body>
			<a href="/page3">Page 3</a>
		</body></html>`,
		"/page2": `<html><body><p>No links here</p></body></html>`,
		"/page3": `<html><body><a href="/">Home</a></body></html>`,
	}
	ts := testServer(pages)
	defer ts.Close()

	config := CrawlConfig{
		Seeds:       []string{ts.URL},
		MaxDepth:    5,
		MaxPages:    50,
		Concurrency: 2,
		Timeout:     5 * time.Second,
	}
	c := New(config)
	graph, err := c.Start(context.Background())
	if err != nil {
		t.Fatalf("crawl failed: %v", err)
	}

	// Should have visited /, /page1, /page2, /page3
	if len(graph.Nodes) < 4 {
		t.Errorf("expected at least 4 nodes, got %d", len(graph.Nodes))
		for u := range graph.Nodes {
			t.Logf("  node: %s", u)
		}
	}
}

func TestCrawlFormExtraction(t *testing.T) {
	pages := map[string]string{
		"/": `<html><body>
			<form action="/login" method="POST">
				<input type="text" name="username" value="">
				<input type="password" name="password" value="">
				<input type="hidden" name="csrf" value="abc123">
				<input type="submit" name="submit" value="Login">
			</form>
		</body></html>`,
		"/login": `<html><body><p>Login page</p></body></html>`,
	}
	ts := testServer(pages)
	defer ts.Close()

	config := CrawlConfig{
		Seeds:       []string{ts.URL},
		MaxDepth:    2,
		MaxPages:    10,
		Concurrency: 1,
		Timeout:     5 * time.Second,
	}
	c := New(config)

	var results []CrawlResult
	var mu sync.Mutex
	graph, err := c.StartWithCallback(context.Background(), func(r CrawlResult) {
		mu.Lock()
		results = append(results, r)
		mu.Unlock()
	})
	if err != nil {
		t.Fatalf("crawl failed: %v", err)
	}

	// Check the root page has a form
	rootURL := ts.URL + "/"
	rootNode, ok := graph.Nodes[rootURL]
	if !ok {
		t.Fatalf("root node %s not found in graph", rootURL)
	}

	if len(rootNode.Forms) != 1 {
		t.Fatalf("expected 1 form, got %d", len(rootNode.Forms))
	}

	form := rootNode.Forms[0]
	if form.Method != "POST" {
		t.Errorf("expected method POST, got %s", form.Method)
	}
	if !strings.HasSuffix(form.Action, "/login") {
		t.Errorf("expected action ending in /login, got %s", form.Action)
	}
	if len(form.Fields) < 3 {
		t.Errorf("expected at least 3 fields, got %d", len(form.Fields))
	}

	// Verify specific fields
	fieldMap := make(map[string]FormField)
	for _, f := range form.Fields {
		fieldMap[f.Name] = f
	}
	if f, ok := fieldMap["csrf"]; !ok || f.Value != "abc123" {
		t.Errorf("expected hidden csrf field with value abc123, got %+v", fieldMap["csrf"])
	}

	// Callback should have been called
	if len(results) == 0 {
		t.Error("callback was never called")
	}
}

func TestCrawlCommentExtraction(t *testing.T) {
	pages := map[string]string{
		"/": `<html><body>
			<!-- TODO: remove debug credentials testuser:testpass123 -->
			<p>Welcome</p>
			<!-- Another comment -->
		</body></html>`,
	}
	ts := testServer(pages)
	defer ts.Close()

	config := CrawlConfig{
		Seeds:       []string{ts.URL},
		MaxDepth:    1,
		MaxPages:    5,
		Concurrency: 1,
		Timeout:     5 * time.Second,
	}
	c := New(config)
	graph, err := c.Start(context.Background())
	if err != nil {
		t.Fatalf("crawl failed: %v", err)
	}

	rootURL := ts.URL + "/"
	node := graph.Nodes[rootURL]
	if node == nil {
		t.Fatal("root node not found")
	}

	if len(node.Comments) != 2 {
		t.Errorf("expected 2 comments, got %d: %v", len(node.Comments), node.Comments)
	}

	found := false
	for _, c := range node.Comments {
		if strings.Contains(c, "testuser:testpass123") {
			found = true
		}
	}
	if !found {
		t.Error("expected to find sensitive info in comments")
	}
}

func TestCrawlScriptExtraction(t *testing.T) {
	pages := map[string]string{
		"/": `<html>
			<head>
				<script src="/js/app.js"></script>
				<script src="https://cdn.example.com/lib.js"></script>
			</head>
			<body>
				<script>var inline = true;</script>
			</body>
		</html>`,
	}
	ts := testServer(pages)
	defer ts.Close()

	config := CrawlConfig{
		Seeds:       []string{ts.URL},
		MaxDepth:    1,
		MaxPages:    5,
		Concurrency: 1,
		Timeout:     5 * time.Second,
	}
	c := New(config)
	graph, err := c.Start(context.Background())
	if err != nil {
		t.Fatalf("crawl failed: %v", err)
	}

	rootURL := ts.URL + "/"
	node := graph.Nodes[rootURL]
	if node == nil {
		t.Fatal("root node not found")
	}

	if len(node.Scripts) != 2 {
		t.Errorf("expected 2 external scripts, got %d: %v", len(node.Scripts), node.Scripts)
	}
}

func TestCrawlScopeEnforcement(t *testing.T) {
	pages := map[string]string{
		"/": `<html><body>
			<a href="/in-scope">In scope</a>
			<a href="https://evil.com/phish">Out of scope</a>
		</body></html>`,
		"/in-scope": `<html><body><p>In scope page</p></body></html>`,
	}
	ts := testServer(pages)
	defer ts.Close()

	// Scope to only the test server
	tsURL, _ := url.Parse(ts.URL)
	scopePattern := strings.ReplaceAll(tsURL.Host, ".", "\\.")

	config := CrawlConfig{
		Seeds:         []string{ts.URL},
		MaxDepth:      3,
		MaxPages:      50,
		Concurrency:   1,
		Timeout:       5 * time.Second,
		ScopePatterns: []string{scopePattern},
	}
	c := New(config)
	graph, err := c.Start(context.Background())
	if err != nil {
		t.Fatalf("crawl failed: %v", err)
	}

	for u := range graph.Nodes {
		if strings.Contains(u, "evil.com") {
			t.Errorf("visited out-of-scope URL: %s", u)
		}
	}
}

func TestCrawlExcludePatterns(t *testing.T) {
	pages := map[string]string{
		"/":       `<html><body><a href="/admin">Admin</a><a href="/logout">Logout</a><a href="/safe">Safe</a></body></html>`,
		"/admin":  `<html><body><p>Admin</p></body></html>`,
		"/logout": `<html><body><p>Logged out</p></body></html>`,
		"/safe":   `<html><body><p>Safe page</p></body></html>`,
	}
	ts := testServer(pages)
	defer ts.Close()

	config := CrawlConfig{
		Seeds:           []string{ts.URL},
		MaxDepth:        3,
		MaxPages:        50,
		Concurrency:     1,
		Timeout:         5 * time.Second,
		ExcludePatterns: []string{"logout", "admin"},
	}
	c := New(config)
	graph, err := c.Start(context.Background())
	if err != nil {
		t.Fatalf("crawl failed: %v", err)
	}

	for u := range graph.Nodes {
		if strings.Contains(u, "logout") || strings.Contains(u, "admin") {
			t.Errorf("visited excluded URL: %s", u)
		}
	}

	// /safe should be visited
	safeURL := ts.URL + "/safe"
	if _, ok := graph.Nodes[safeURL]; !ok {
		t.Errorf("expected %s to be visited", safeURL)
	}
}

func TestCrawlMaxDepth(t *testing.T) {
	pages := map[string]string{
		"/":   `<html><body><a href="/d1">D1</a></body></html>`,
		"/d1": `<html><body><a href="/d2">D2</a></body></html>`,
		"/d2": `<html><body><a href="/d3">D3</a></body></html>`,
		"/d3": `<html><body><a href="/d4">D4</a></body></html>`,
		"/d4": `<html><body><p>Deep</p></body></html>`,
	}
	ts := testServer(pages)
	defer ts.Close()

	config := CrawlConfig{
		Seeds:       []string{ts.URL},
		MaxDepth:    2,
		MaxPages:    50,
		Concurrency: 1,
		Timeout:     5 * time.Second,
	}
	c := New(config)
	graph, err := c.Start(context.Background())
	if err != nil {
		t.Fatalf("crawl failed: %v", err)
	}

	// Depth 0: /, Depth 1: /d1, Depth 2: /d2
	// /d3, /d4 should NOT be visited (depth 3 and 4)
	d3URL := ts.URL + "/d3"
	d4URL := ts.URL + "/d4"
	if _, ok := graph.Nodes[d3URL]; ok {
		t.Errorf("should not have crawled %s (beyond max depth)", d3URL)
	}
	if _, ok := graph.Nodes[d4URL]; ok {
		t.Errorf("should not have crawled %s (beyond max depth)", d4URL)
	}
}

func TestCrawlMaxPages(t *testing.T) {
	// Create many pages
	pages := make(map[string]string)
	var links []string
	for i := 0; i < 20; i++ {
		path := fmt.Sprintf("/page%d", i)
		links = append(links, fmt.Sprintf(`<a href="%s">P%d</a>`, path, i))
		pages[path] = `<html><body><p>Page</p></body></html>`
	}
	pages["/"] = fmt.Sprintf(`<html><body>%s</body></html>`, strings.Join(links, "\n"))

	ts := testServer(pages)
	defer ts.Close()

	config := CrawlConfig{
		Seeds:       []string{ts.URL},
		MaxDepth:    5,
		MaxPages:    5,
		Concurrency: 1,
		Timeout:     5 * time.Second,
	}
	c := New(config)
	graph, err := c.Start(context.Background())
	if err != nil {
		t.Fatalf("crawl failed: %v", err)
	}

	if len(graph.Nodes) > 6 { // MaxPages=5 + some slack for race
		t.Errorf("expected at most ~5 pages, got %d", len(graph.Nodes))
	}
}

func TestCrawlRobotsTxt(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("/robots.txt", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/plain")
		fmt.Fprint(w, "User-agent: *\nDisallow: /secret/\nAllow: /secret/public\n")
	})
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		fmt.Fprint(w, `<html><body>
			<a href="/secret/data">Secret</a>
			<a href="/secret/public">Public</a>
			<a href="/open">Open</a>
		</body></html>`)
	})
	mux.HandleFunc("/secret/data", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		fmt.Fprint(w, `<html><body>Secret data</body></html>`)
	})
	mux.HandleFunc("/secret/public", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		fmt.Fprint(w, `<html><body>Public secret</body></html>`)
	})
	mux.HandleFunc("/open", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		fmt.Fprint(w, `<html><body>Open page</body></html>`)
	})
	ts := httptest.NewServer(mux)
	defer ts.Close()

	config := CrawlConfig{
		Seeds:            []string{ts.URL},
		MaxDepth:         3,
		MaxPages:         50,
		Concurrency:      1,
		Timeout:          5 * time.Second,
		RespectRobotsTxt: true,
	}
	c := New(config)
	graph, err := c.Start(context.Background())
	if err != nil {
		t.Fatalf("crawl failed: %v", err)
	}

	// /secret/data should be disallowed
	secretURL := ts.URL + "/secret/data"
	if node, ok := graph.Nodes[secretURL]; ok && node.Error != "disallowed by robots.txt" {
		t.Errorf("expected /secret/data to be blocked by robots.txt, got error=%q", node.Error)
	}

	// /open should be visited
	openURL := ts.URL + "/open"
	if _, ok := graph.Nodes[openURL]; !ok {
		t.Error("expected /open to be visited")
	}
}

func TestCrawlNonHTMLSkipped(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		fmt.Fprint(w, `<html><body><a href="/data.json">JSON</a><a href="/page">Page</a></body></html>`)
	})
	mux.HandleFunc("/data.json", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprint(w, `{"key": "value"}`)
	})
	mux.HandleFunc("/page", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		fmt.Fprint(w, `<html><body><p>Hello</p></body></html>`)
	})
	ts := httptest.NewServer(mux)
	defer ts.Close()

	config := CrawlConfig{
		Seeds:       []string{ts.URL},
		MaxDepth:    3,
		MaxPages:    50,
		Concurrency: 1,
		Timeout:     5 * time.Second,
	}
	c := New(config)
	graph, err := c.Start(context.Background())
	if err != nil {
		t.Fatalf("crawl failed: %v", err)
	}

	jsonURL := ts.URL + "/data.json"
	if node, ok := graph.Nodes[jsonURL]; ok {
		if len(node.Links) > 0 || len(node.Forms) > 0 {
			t.Error("JSON endpoint should not have extracted HTML elements")
		}
	}
}

func TestCrawlStop(t *testing.T) {
	// Create a server with slow responses
	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		var links []string
		for i := 0; i < 100; i++ {
			links = append(links, fmt.Sprintf(`<a href="/slow%d">S%d</a>`, i, i))
		}
		fmt.Fprintf(w, `<html><body>%s</body></html>`, strings.Join(links, ""))
	})
	for i := 0; i < 100; i++ {
		mux.HandleFunc(fmt.Sprintf("/slow%d", i), func(w http.ResponseWriter, r *http.Request) {
			time.Sleep(500 * time.Millisecond)
			w.Header().Set("Content-Type", "text/html")
			fmt.Fprint(w, `<html><body><p>Slow</p></body></html>`)
		})
	}
	ts := httptest.NewServer(mux)
	defer ts.Close()

	config := CrawlConfig{
		Seeds:       []string{ts.URL},
		MaxDepth:    5,
		MaxPages:    1000,
		Concurrency: 2,
		Timeout:     5 * time.Second,
	}
	c := New(config)

	// Stop after a short time
	go func() {
		time.Sleep(200 * time.Millisecond)
		c.Stop()
	}()

	graph, _ := c.Start(context.Background())
	// Should have stopped before crawling all 100 pages
	if len(graph.Nodes) >= 50 {
		t.Errorf("expected fewer than 50 pages after early stop, got %d", len(graph.Nodes))
	}
}

func TestCrawlRelativeURLs(t *testing.T) {
	pages := map[string]string{
		"/": `<html><body>
			<a href="page1">Relative</a>
			<a href="./page2">Dot relative</a>
			<a href="/page3">Absolute path</a>
			<a href="../page4">Parent relative</a>
		</body></html>`,
		"/page1": `<html><body><p>P1</p></body></html>`,
		"/page2": `<html><body><p>P2</p></body></html>`,
		"/page3": `<html><body><p>P3</p></body></html>`,
		"/page4": `<html><body><p>P4</p></body></html>`,
	}
	ts := testServer(pages)
	defer ts.Close()

	config := CrawlConfig{
		Seeds:       []string{ts.URL},
		MaxDepth:    2,
		MaxPages:    20,
		Concurrency: 1,
		Timeout:     5 * time.Second,
	}
	c := New(config)
	graph, err := c.Start(context.Background())
	if err != nil {
		t.Fatalf("crawl failed: %v", err)
	}

	// All relative URLs should be resolved
	for _, path := range []string{"/page1", "/page2", "/page3"} {
		fullURL := ts.URL + path
		if _, ok := graph.Nodes[fullURL]; !ok {
			t.Errorf("expected %s to be visited", fullURL)
		}
	}
}

func TestCrawlCustomHeaders(t *testing.T) {
	var gotAuth string
	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		gotAuth = r.Header.Get("Authorization")
		w.Header().Set("Content-Type", "text/html")
		fmt.Fprint(w, `<html><body><p>Hello</p></body></html>`)
	})
	ts := httptest.NewServer(mux)
	defer ts.Close()

	config := CrawlConfig{
		Seeds:       []string{ts.URL},
		MaxDepth:    1,
		MaxPages:    5,
		Concurrency: 1,
		Timeout:     5 * time.Second,
		Headers:     map[string]string{"Authorization": "Bearer test-token"},
	}
	c := New(config)
	_, err := c.Start(context.Background())
	if err != nil {
		t.Fatalf("crawl failed: %v", err)
	}

	if gotAuth != "Bearer test-token" {
		t.Errorf("expected Authorization header 'Bearer test-token', got %q", gotAuth)
	}
}

func TestCrawlGraphEdges(t *testing.T) {
	pages := map[string]string{
		"/": `<html><body>
			<a href="/a">A</a>
			<a href="/b">B</a>
		</body></html>`,
		"/a": `<html><body><a href="/b">B from A</a></body></html>`,
		"/b": `<html><body><a href="/a">A from B</a></body></html>`,
	}
	ts := testServer(pages)
	defer ts.Close()

	config := CrawlConfig{
		Seeds:       []string{ts.URL},
		MaxDepth:    3,
		MaxPages:    20,
		Concurrency: 1,
		Timeout:     5 * time.Second,
	}
	c := New(config)
	graph, err := c.Start(context.Background())
	if err != nil {
		t.Fatalf("crawl failed: %v", err)
	}

	rootURL := ts.URL + "/"
	edges, ok := graph.Edges[rootURL]
	if !ok {
		t.Fatal("root URL not found in edges")
	}
	if len(edges) < 2 {
		t.Errorf("expected at least 2 edges from root, got %d", len(edges))
	}
}

// --- Unit tests for internal helpers ---

func TestNormalizeURL(t *testing.T) {
	tests := []struct {
		input    string
		expected string
	}{
		{"https://Example.COM/path", "https://example.com/path"},
		{"https://example.com/path#fragment", "https://example.com/path"},
		{"https://example.com", "https://example.com/"},
		{"example.com/path", "https://example.com/path"},
		{"", ""},
		{"ftp://example.com", ""},
		{"javascript:alert(1)", ""},
	}

	for _, tt := range tests {
		got := normalizeURL(tt.input)
		if got != tt.expected {
			t.Errorf("normalizeURL(%q) = %q, want %q", tt.input, got, tt.expected)
		}
	}
}

func TestResolveURL(t *testing.T) {
	base, _ := url.Parse("https://example.com/dir/page")
	tests := []struct {
		raw      string
		expected string
	}{
		{"/absolute", "https://example.com/absolute"},
		{"relative", "https://example.com/dir/relative"},
		{"../up", "https://example.com/up"},
		{"https://other.com/ext", "https://other.com/ext"},
		{"javascript:void(0)", ""},
		{"mailto:test@test.com", ""},
		{"#anchor", ""},
		{"", ""},
		{"data:text/html,hello", ""},
	}

	for _, tt := range tests {
		got := resolveURL(tt.raw, base)
		if got != tt.expected {
			t.Errorf("resolveURL(%q) = %q, want %q", tt.raw, got, tt.expected)
		}
	}
}

func TestIsHTMLContent(t *testing.T) {
	tests := []struct {
		ct       string
		expected bool
	}{
		{"text/html", true},
		{"text/html; charset=utf-8", true},
		{"application/xhtml+xml", true},
		{"application/json", false},
		{"image/png", false},
		{"", false},
	}

	for _, tt := range tests {
		got := isHTMLContent(tt.ct)
		if got != tt.expected {
			t.Errorf("isHTMLContent(%q) = %v, want %v", tt.ct, got, tt.expected)
		}
	}
}

func TestParseHTMLExtractsAllElements(t *testing.T) {
	htmlContent := `<html>
	<head>
		<link rel="stylesheet" href="/css/style.css">
		<script src="/js/app.js"></script>
	</head>
	<body>
		<!-- Secret comment -->
		<a href="/link1">Link 1</a>
		<a href="/link2">Link 2</a>
		<img src="/img/photo.jpg">
		<iframe src="/embed"></iframe>
		<form action="/submit" method="POST">
			<input type="text" name="query" value="default">
			<select name="filter">
				<option value="a">A</option>
			</select>
			<textarea name="body"></textarea>
		</form>
		<!-- Another comment -->
	</body>
	</html>`

	base, _ := url.Parse("https://example.com/")
	links, _, forms, comments, scripts, _ := parseHTML(strings.NewReader(htmlContent), base)

	// Links: /link1, /link2, /css/style.css, /img/photo.jpg, /embed
	if len(links) < 5 {
		t.Errorf("expected at least 5 links, got %d: %v", len(links), links)
	}

	// Scripts
	if len(scripts) != 1 {
		t.Errorf("expected 1 script, got %d: %v", len(scripts), scripts)
	}

	// Comments
	if len(comments) != 2 {
		t.Errorf("expected 2 comments, got %d: %v", len(comments), comments)
	}

	// Forms
	if len(forms) != 1 {
		t.Errorf("expected 1 form, got %d", len(forms))
	} else {
		f := forms[0]
		if f.Action != "https://example.com/submit" {
			t.Errorf("expected action https://example.com/submit, got %s", f.Action)
		}
		if f.Method != "POST" {
			t.Errorf("expected method POST, got %s", f.Method)
		}
		// Fields: query (text), filter (select), body (textarea)
		if len(f.Fields) != 3 {
			t.Errorf("expected 3 fields, got %d: %+v", len(f.Fields), f.Fields)
		}
	}
}

func TestInScope(t *testing.T) {
	c := New(CrawlConfig{
		ScopePatterns:   []string{`example\.com`},
		ExcludePatterns: []string{`logout`, `\.pdf$`},
	})

	tests := []struct {
		url      string
		expected bool
	}{
		{"https://example.com/page", true},
		{"https://example.com/logout", false},
		{"https://example.com/file.pdf", false},
		{"https://other.com/page", false},
	}

	for _, tt := range tests {
		got := c.inScope(tt.url)
		if got != tt.expected {
			t.Errorf("inScope(%q) = %v, want %v", tt.url, got, tt.expected)
		}
	}
}

func TestCrawlImageLinksExtracted(t *testing.T) {
	pages := map[string]string{
		"/": `<html><body>
			<img src="/images/logo.png">
			<iframe src="/widget"></iframe>
		</body></html>`,
		"/widget": `<html><body><p>Widget</p></body></html>`,
	}
	ts := testServer(pages)
	defer ts.Close()

	config := CrawlConfig{
		Seeds:       []string{ts.URL},
		MaxDepth:    1,
		MaxPages:    10,
		Concurrency: 1,
		Timeout:     5 * time.Second,
	}
	c := New(config)
	graph, err := c.Start(context.Background())
	if err != nil {
		t.Fatalf("crawl failed: %v", err)
	}

	rootURL := ts.URL + "/"
	node := graph.Nodes[rootURL]
	if node == nil {
		t.Fatal("root node not found")
	}

	// Should have /images/logo.png and /widget as links
	foundImg := false
	foundIframe := false
	for _, l := range node.Links {
		if strings.Contains(l, "/images/logo.png") {
			foundImg = true
		}
		if strings.Contains(l, "/widget") {
			foundIframe = true
		}
	}
	if !foundImg {
		t.Error("expected img src to be extracted as link")
	}
	if !foundIframe {
		t.Error("expected iframe src to be extracted as link")
	}
}

func TestCrawlErrorHandling(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		fmt.Fprint(w, `<html><body><a href="/error">Error</a></body></html>`)
	})
	mux.HandleFunc("/error", func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusInternalServerError)
		w.Header().Set("Content-Type", "text/html")
		fmt.Fprint(w, `<html><body>Server Error</body></html>`)
	})
	ts := httptest.NewServer(mux)
	defer ts.Close()

	config := CrawlConfig{
		Seeds:       []string{ts.URL},
		MaxDepth:    2,
		MaxPages:    10,
		Concurrency: 1,
		Timeout:     5 * time.Second,
	}
	c := New(config)
	graph, err := c.Start(context.Background())
	if err != nil {
		t.Fatalf("crawl should not fail on HTTP errors: %v", err)
	}

	errorURL := ts.URL + "/error"
	node := graph.Nodes[errorURL]
	if node == nil {
		t.Fatal("error page should still be in graph")
	}
	if node.StatusCode != 500 {
		t.Errorf("expected status 500, got %d", node.StatusCode)
	}
}
