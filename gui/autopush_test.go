package main

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/loudmumble/pry/pkg/scanner"
)

// Data Flow → "Auto-push findings to SysReptor" must actually push.
func TestAutoPushSendsFindingToSysReptor(t *testing.T) {
	got := make(chan string, 1)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		got <- r.URL.Path
		w.WriteHeader(http.StatusCreated)
	}))
	defer srv.Close()

	app := &App{sysReptorConfig: SysReptorConfig{BaseURL: srv.URL, APIToken: "t", ProjectID: "p1"}}
	f := scanner.Finding{CheckName: "sqli-error", Severity: "high", Description: "d"}

	app.maybeAutoPush(f) // switched off: nothing is sent
	select {
	case p := <-got:
		t.Fatalf("pushed while disabled: %s", p)
	case <-time.After(200 * time.Millisecond):
	}

	app.sysReptorConfig.Enabled = true
	app.maybeAutoPush(f)
	select {
	case p := <-got:
		if !strings.Contains(p, "/pentestprojects/p1/findings/") {
			t.Errorf("pushed to %s", p)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("finding was not pushed to SysReptor")
	}
}
