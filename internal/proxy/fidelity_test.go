package proxy

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"io"
	"math/big"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"
)

func generateTestClientCertPEM(t *testing.T, cn string) (string, string, *x509.Certificate) {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1001),
		Subject:      pkix.Name{CommonName: cn},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		t.Fatalf("create cert: %v", err)
	}
	parsed, _ := x509.ParseCertificate(der)
	keyBytes, _ := x509.MarshalECPrivateKey(priv)
	certPEM := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
	keyPEM := string(pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyBytes}))
	return certPEM, keyPEM, parsed
}

func TestHostOverrideAndPerHostMTLS(t *testing.T) {
	certPEM, keyPEM, clientCert := generateTestClientCertPEM(t, "pry-mtls-tester")
	pool := x509.NewCertPool()
	pool.AddCert(clientCert)

	// Start an mTLS server requiring a valid client cert.
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.TLS == nil || len(r.TLS.PeerCertificates) == 0 {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		_, _ = w.Write([]byte("mtls-ok:" + r.TLS.PeerCertificates[0].Subject.CommonName + ":" + r.Host))
	}))
	srv.TLS = &tls.Config{
		ClientAuth: tls.RequireAndVerifyClientCert,
		ClientCAs:  pool,
	}
	srv.StartTLS()
	defer srv.Close()

	u, _ := url.Parse(srv.URL)
	p := New()
	// Map fake hostname "mtls.internal.test" -> local httptest server address.
	p.SetHostOverrides([]HostOverride{{Host: "mtls.internal.test", Target: u.Host}})
	if err := p.AddClientCertRule(ClientCertRule{
		HostPattern: "*.internal.test",
		CertPEM:     certPEM,
		KeyPEM:      keyPEM,
	}); err != nil {
		t.Fatalf("AddClientCertRule failed: %v", err)
	}

	// Verify GetClientCertRules redacts KeyPEM.
	rules := p.GetClientCertRules()
	if len(rules) != 1 || rules[0].KeyPEM != "" {
		t.Fatalf("expected 1 redacted cert rule, got %+v", rules)
	}

	// Perform request via proxy's transport using the overridden hostname.
	client := &http.Client{Transport: p.getTransport(), Timeout: 5 * time.Second}
	resp, err := client.Get("https://mtls.internal.test/secret")
	if err != nil {
		t.Fatalf("mTLS request with HostOverride failed: %v", err)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != http.StatusOK || !strings.Contains(string(body), "mtls-ok:pry-mtls-tester") {
		t.Fatalf("unexpected response (%d): %s", resp.StatusCode, string(body))
	}
}

func TestInvisibleProxyRelativeURI(t *testing.T) {
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("invisible-hit:" + r.URL.Path))
	}))
	defer backend.Close()
	bu, _ := url.Parse(backend.URL)

	p := New(WithAddr("127.0.0.1"), WithPort(0))
	p.SetInvisibleMode(true)
	p.SetHostOverrides([]HostOverride{{Host: "app.invisible.test", Target: bu.Host}})
	if err := p.Start(); err != nil {
		t.Fatalf("proxy start: %v", err)
	}
	defer p.Stop()

	// Send a direct relative-URI HTTP request (no proxy URL prefix, no CONNECT) straight to the proxy port.
	req, _ := http.NewRequest("GET", "http://"+p.ListenAddr()+"/hello-invisible", nil)
	req.Host = "app.invisible.test"
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("invisible request failed: %v", err)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	if !strings.Contains(string(body), "invisible-hit:/hello-invisible") {
		t.Fatalf("unexpected invisible proxy response: %s", string(body))
	}
}

func TestClientCertMostSpecificWildcard(t *testing.T) {
	broadCert, broadKey, _ := generateTestClientCertPEM(t, "broad-wildcard")
	specificCert, specificKey, _ := generateTestClientCertPEM(t, "specific-wildcard")

	p := New()
	if err := p.AddClientCertRule(ClientCertRule{HostPattern: "*.internal.test", CertPEM: broadCert, KeyPEM: broadKey}); err != nil {
		t.Fatalf("add broad cert: %v", err)
	}
	if err := p.AddClientCertRule(ClientCertRule{HostPattern: "*.api.internal.test", CertPEM: specificCert, KeyPEM: specificKey}); err != nil {
		t.Fatalf("add specific cert: %v", err)
	}

	for i := 0; i < 20; i++ {
		cert, ok := p.matchClientCert("v1.api.internal.test")
		if !ok || len(cert.Certificate) == 0 {
			t.Fatal("expected matching client cert")
		}
		leaf, err := x509.ParseCertificate(cert.Certificate[0])
		if err != nil {
			t.Fatalf("parse leaf: %v", err)
		}
		if leaf.Subject.CommonName != "specific-wildcard" {
			t.Fatalf("iteration %d: expected most specific wildcard cert, got %q", i, leaf.Subject.CommonName)
		}
	}
}
