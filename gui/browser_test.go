package main

import (
	"strings"
	"testing"
)

func TestBrowserStartURL(t *testing.T) {
	ok := map[string]string{
		"":                            "about:blank",
		"example.com":                 "https://example.com",
		"http://127.0.0.1:3000/login": "http://127.0.0.1:3000/login",
		"https://a.test/x?y=1":        "https://a.test/x?y=1",
	}
	for in, want := range ok {
		got, err := browserStartURL(in)
		if err != nil || got != want {
			t.Errorf("browserStartURL(%q) = %q, %v; want %q", in, got, err, want)
		}
	}
	for _, bad := range []string{
		"--renderer-cmd-prefix=/bin/sh",
		"file:///etc/passwd",
		"javascript:alert(1)",
		"chrome://settings",
		"https://",
	} {
		if got, err := browserStartURL(bad); err == nil {
			t.Errorf("browserStartURL(%q) = %q; want an error", bad, got)
		}
	}
}

func TestBrowserArgsRouteThroughProxy(t *testing.T) {
	args := browserArgs("127.0.0.1:8888", "/tmp/profile", "https://a.test/")
	joined := strings.Join(args, " ")
	for _, want := range []string{"--proxy-server=http://127.0.0.1:8888", "--user-data-dir=/tmp/profile", "--proxy-bypass-list=<-loopback>"} {
		if !strings.Contains(joined, want) {
			t.Errorf("missing %s in %v", want, args)
		}
	}
	if args[len(args)-1] != "https://a.test/" {
		t.Errorf("start URL must be the last argument: %v", args)
	}
	if got := proxyDialAddr("0.0.0.0", 8080); got != "127.0.0.1:8080" {
		t.Errorf("proxyDialAddr wildcard = %s", got)
	}
	if got := proxyDialAddr("::1", 8080); got != "[::1]:8080" {
		t.Errorf("proxyDialAddr ipv6 = %s", got)
	}
}
