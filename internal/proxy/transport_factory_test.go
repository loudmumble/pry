package proxy

import (
	"crypto/tls"
	"crypto/x509"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"
)

func TestBuildHTTPTransportHostOverrideAndMTLS(t *testing.T) {
	certPEM, keyPEM, clientCert := generateTestClientCertPEM(t, "factory-mtls-client")
	pool := x509.NewCertPool()
	pool.AddCert(clientCert)

	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.TLS == nil || len(r.TLS.PeerCertificates) == 0 {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		_, _ = w.Write([]byte("factory-ok:" + r.TLS.PeerCertificates[0].Subject.CommonName))
	}))
	srv.TLS = &tls.Config{
		ClientAuth: tls.RequireAndVerifyClientCert,
		ClientCAs:  pool,
	}
	srv.StartTLS()
	defer srv.Close()

	u, _ := url.Parse(srv.URL)
	tr, err := BuildHTTPTransport(TransportFactoryConfig{
		HostOverrides: []HostOverride{{Host: "svc.factory.test", Target: u.Host}},
		ClientCerts:   []ClientCertRule{{HostPattern: "*.factory.test", CertPEM: certPEM, KeyPEM: keyPEM}},
		VerifyTLS:     false,
		ForceHTTP2:    true,
	})
	if err != nil {
		t.Fatalf("BuildHTTPTransport failed: %v", err)
	}
	defer tr.CloseIdleConnections()

	client := &http.Client{Transport: tr, Timeout: 5 * time.Second}
	resp, err := client.Get("https://svc.factory.test/check")
	if err != nil {
		t.Fatalf("GET via factory transport failed: %v", err)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != http.StatusOK || !strings.Contains(string(body), "factory-ok:factory-mtls-client") {
		t.Fatalf("unexpected response (%d): %s", resp.StatusCode, string(body))
	}

	// Also verify Proxy.BuildClientTransport inherits active proxy overrides + mTLS.
	p := New()
	p.SetHostOverrides([]HostOverride{{Host: "svc.factory.test", Target: u.Host}})
	if err := p.AddClientCertRule(ClientCertRule{HostPattern: "*.factory.test", CertPEM: certPEM, KeyPEM: keyPEM}); err != nil {
		t.Fatalf("AddClientCertRule failed: %v", err)
	}
	ptr, err := p.BuildClientTransport(false, false)
	if err != nil {
		t.Fatalf("Proxy.BuildClientTransport failed: %v", err)
	}
	defer ptr.CloseIdleConnections()
	pClient := &http.Client{Transport: ptr, Timeout: 5 * time.Second}
	pResp, err := pClient.Get("https://svc.factory.test/check")
	if err != nil {
		t.Fatalf("GET via Proxy.BuildClientTransport failed: %v", err)
	}
	defer pResp.Body.Close()
	pBody, _ := io.ReadAll(pResp.Body)
	if pResp.StatusCode != http.StatusOK || !strings.Contains(string(pBody), "factory-ok:factory-mtls-client") {
		t.Fatalf("unexpected Proxy.BuildClientTransport response (%d): %s", pResp.StatusCode, string(pBody))
	}

	// Invalid UpstreamProxy must return an explicit error instead of falling back to direct egress.
	if _, err := BuildHTTPTransport(TransportFactoryConfig{UpstreamProxy: "://bad-proxy"}); err == nil {
		t.Fatal("expected error for invalid UpstreamProxy URL, got nil")
	}
}
