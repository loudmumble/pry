package main

import (
	"crypto/sha256"
	"crypto/x509"
	"encoding/pem"
	"fmt"
	"strings"
	"testing"

	"github.com/loudmumble/pry/pkg/proxy"
)

func TestCAFingerprintAndExport(t *testing.T) {
	ca, err := proxy.LoadOrCreateCA(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	pemBytes := ca.CertPEM()
	block, _ := pem.Decode(pemBytes)
	if _, err := x509.ParseCertificate(block.Bytes); err != nil {
		t.Fatal(err)
	}

	sum := sha256.Sum256(block.Bytes)
	want := strings.ToUpper(fmt.Sprintf("%x", sum[:1]))
	fp := caFingerprint(pemBytes)
	if !strings.HasPrefix(fp, want+":") || len(strings.Split(fp, ":")) != 32 {
		t.Errorf("fingerprint %q is not SHA-256 of the DER certificate", fp)
	}

	der, err := caExportBytes(pemBytes, "/tmp/pry-ca.CRT")
	if err != nil || string(der) != string(block.Bytes) {
		t.Errorf("DER export: err %v, %d bytes", err, len(der))
	}
	same, _ := caExportBytes(pemBytes, "/tmp/pry-ca.pem")
	if string(same) != string(pemBytes) {
		t.Error("PEM export changed the certificate")
	}
	if caFingerprint([]byte("not pem")) != "" {
		t.Error("fingerprint of garbage should be empty")
	}
}
