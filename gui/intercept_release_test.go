package main

import (
	"testing"

	"github.com/loudmumble/pry/pkg/proxy"
)

// Turning intercept off forwards whatever was already held, so the browser
// is not left waiting on requests nobody will look at.
func TestDisablingInterceptReleasesHeldItems(t *testing.T) {
	a := NewApp()
	req := make(chan proxy.InterceptDecision, 1)
	resp := make(chan proxy.ResponseInterceptDecision, 1)
	a.interceptQueue["int-1"] = &interceptPending{entry: &proxy.RequestEntry{}, decision: req}
	a.responseInterceptQueue["resp-1"] = &responseInterceptPending{entry: &proxy.RequestEntry{}, decision: resp}

	a.SetInterceptEnabled(false)
	a.SetResponseInterceptEnabled(false)

	select {
	case d := <-req:
		if d.Action != proxy.ActionForward {
			t.Errorf("held request got %v, want forward", d.Action)
		}
	default:
		t.Error("held request was not released")
	}
	select {
	case d := <-resp:
		if d.Action != proxy.ActionForward {
			t.Errorf("held response got %v, want forward", d.Action)
		}
	default:
		t.Error("held response was not released")
	}

	// A second toggle with a decision already queued must not block.
	a.interceptQueue["int-2"] = &interceptPending{entry: &proxy.RequestEntry{}, decision: req}
	req <- proxy.InterceptDecision{Action: proxy.ActionDrop}
	a.SetInterceptEnabled(false)
	if d := <-req; d.Action != proxy.ActionDrop {
		t.Errorf("existing decision was replaced: %v", d.Action)
	}
}
