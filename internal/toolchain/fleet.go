package toolchain

import (
	"crypto/x509"
	"net/http"
	"os"
	"sync"
	"time"

	"github.com/loudmumble/mtls-core/mtls"
)

// fleetHTTP returns the client used to reach the agentic fleet (Marshald/Athena/
// Sidekick). When PRY_TLS_CERT/KEY/CA are set, pry presents its darkwarden-issued
// SVID and verifies the fleet CA — mutual TLS, so Marshald binds pry's registration to
// its proven identity (channel-binding). Otherwise it falls back to plain HTTP so an
// un-provisioned dev setup still works. Non-fleet tools (burrow/wraith/tls) keep using
// the plain apiGet/apiPost client and are unaffected.
var (
	fleetOnce   sync.Once
	fleetClient *http.Client
)

func fleetHTTP() *http.Client {
	fleetOnce.Do(func() {
		fleetClient = &http.Client{Timeout: 15 * time.Second}
		certPath, keyPath, caPath := os.Getenv("PRY_TLS_CERT"), os.Getenv("PRY_TLS_KEY"), os.Getenv("PRY_TLS_CA")
		if certPath == "" || keyPath == "" || caPath == "" {
			return // plain-HTTP fallback (not yet provisioned with an SVID)
		}
		certPEM, err := os.ReadFile(certPath)
		if err != nil {
			return
		}
		keyPEM, err := os.ReadFile(keyPath)
		if err != nil {
			return
		}
		caPEM, err := os.ReadFile(caPath)
		if err != nil {
			return
		}
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM(caPEM) {
			return
		}
		tlsCfg, err := mtls.ClientConfig(certPEM, keyPEM, pool, "")
		if err != nil {
			return
		}
		fleetClient.Transport = &http.Transport{TLSClientConfig: tlsCfg}
	})
	return fleetClient
}

// fleetGet / fleetPost are the mTLS-aware equivalents of apiGet / apiPost, used
// only for the fleet agents so their requests are channel-bound.
func fleetGet(url string, result interface{}) error { return doGet(fleetHTTP(), url, result) }
func fleetPost(url string, payload, result interface{}) error {
	return doPost(fleetHTTP(), url, payload, result)
}
