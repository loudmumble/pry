package main

import (
	"crypto/sha256"
	"encoding/pem"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/loudmumble/pry/pkg/proxy"
)

// caFingerprint is the SHA-256 fingerprint of the certificate itself (its DER
// bytes), the value browsers and openssl show — not a hash of the PEM text.
func caFingerprint(certPEM []byte) string {
	block, _ := pem.Decode(certPEM)
	if block == nil {
		return ""
	}
	sum := sha256.Sum256(block.Bytes)
	parts := make([]string, len(sum))
	for i, b := range sum {
		parts[i] = fmt.Sprintf("%02X", b)
	}
	return strings.Join(parts, ":")
}

// caExportBytes returns the certificate in the format the file name asks for:
// DER for .der, .cer and .crt (what Windows, macOS keychains and Android
// expect), PEM otherwise.
func caExportBytes(certPEM []byte, path string) ([]byte, error) {
	switch strings.ToLower(filepath.Ext(path)) {
	case ".der", ".cer", ".crt":
		block, _ := pem.Decode(certPEM)
		if block == nil {
			return nil, fmt.Errorf("CA certificate is not valid PEM")
		}
		return block.Bytes, nil
	default:
		return certPEM, nil
	}
}

// RegenerateCA replaces Pry's CA with a new one. The old certificate and key
// are kept beside it with a .bak timestamp. Browsers that trusted the old CA
// must import the new one, and a running proxy keeps the old CA until it is
// restarted. Returns the new fingerprint.
func (a *App) RegenerateCA() (string, error) {
	home, err := os.UserHomeDir()
	if err != nil {
		return "", err
	}
	dir := filepath.Join(home, ".pry")
	stamp := time.Now().Format("20060102-150405")
	for _, name := range []string{"ca.pem", "ca-key.pem"} {
		p := filepath.Join(dir, name)
		if _, err := os.Stat(p); err == nil {
			if err := os.Rename(p, p+".bak-"+stamp); err != nil {
				return "", fmt.Errorf("keep old %s: %w", name, err)
			}
		}
	}
	ca, err := proxy.LoadOrCreateCA(dir)
	if err != nil {
		return "", err
	}
	a.mu.Lock()
	a.ca = ca
	a.mu.Unlock()
	return caFingerprint(ca.CertPEM()), nil
}
