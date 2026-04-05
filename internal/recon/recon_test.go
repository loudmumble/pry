package recon

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

func TestRunBasicDomain(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Server", "nginx/1.21")
		w.Header().Set("X-Powered-By", "Express")
		w.Write([]byte("<html><head><title>Test App</title></head><body><div id='root'></div></body></html>"))
	}))
	defer srv.Close()

	// Extract host from test server URL
	host := srv.URL[len("http://"):]

	result, err := Run(context.Background(), Config{
		Domain:      host,
		TechDetect:  true,
		Concurrency: 2,
		Timeout:     5 * time.Second,
	})
	if err != nil {
		t.Fatalf("Run failed: %v", err)
	}

	if len(result.Subdomains) == 0 {
		t.Fatal("Expected at least 1 subdomain (the domain itself)")
	}

	if len(result.LiveHosts) == 0 {
		t.Fatal("Expected at least 1 live host")
	}

	found := false
	for _, h := range result.LiveHosts {
		if h.StatusCode == 200 {
			found = true
			if h.Title != "Test App" {
				t.Errorf("Expected title 'Test App', got %q", h.Title)
			}
		}
	}
	if !found {
		t.Error("Expected a 200 status code host")
	}
}

func TestDetectTechnologies(t *testing.T) {
	headers := http.Header{}
	headers.Set("Server", "nginx/1.21")
	headers.Set("X-Powered-By", "Express")

	body := `<html><script src="/wp-content/themes/main.js"></script></html>`

	techs := detectTechnologies(headers, body)
	techMap := map[string]bool{}
	for _, tech := range techs {
		techMap[tech] = true
	}

	if !techMap["Nginx"] {
		t.Error("Expected Nginx detection")
	}
	if !techMap["Express.js"] {
		t.Error("Expected Express.js detection")
	}
	if !techMap["WordPress"] {
		t.Error("Expected WordPress detection")
	}
}

func TestDeduplication(t *testing.T) {
	input := []string{"example.com", "EXAMPLE.COM", "sub.example.com", "example.com"}
	result := dedupe(input)
	if len(result) != 2 {
		t.Errorf("Expected 2 unique items, got %d: %v", len(result), result)
	}
}

func TestRunEmptyDomain(t *testing.T) {
	_, err := Run(context.Background(), Config{})
	if err == nil {
		t.Fatal("Expected error for empty domain")
	}
}

func TestRunContextCancelled(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel() // cancel immediately

	result, err := Run(ctx, Config{
		Domain:  "example.com",
		Timeout: 1 * time.Second,
	})
	if err != nil {
		t.Fatalf("Run failed: %v", err)
	}
	// With cancelled context, no live hosts should be found
	if len(result.LiveHosts) > 0 {
		t.Log("Warning: some hosts probed despite cancelled context")
	}
}
