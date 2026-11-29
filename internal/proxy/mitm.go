package proxy

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"fmt"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/loudmumble/pry/internal/config"
)

// lruEntry is a node in the doubly-linked list used by lruCertCache.
type lruEntry struct {
	key        string
	cert       *tls.Certificate
	prev, next *lruEntry
}

// lruCertCache is a concurrency-safe LRU cache for TLS leaf certificates.
type lruCertCache struct {
	mu       sync.Mutex
	capacity int
	entries  map[string]*lruEntry
	head     *lruEntry // most recently used
	tail     *lruEntry // least recently used
}

func newLRUCertCache(capacity int) *lruCertCache {
	return &lruCertCache{
		capacity: capacity,
		entries:  make(map[string]*lruEntry, capacity),
	}
}

// Get retrieves a certificate from the cache, returning it and true if found.
// Accessing an entry moves it to the front (most recently used).
func (c *lruCertCache) Get(key string) (*tls.Certificate, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()

	e, ok := c.entries[key]
	if !ok {
		return nil, false
	}
	c.moveToFront(e)
	return e.cert, true
}

// Put adds a certificate to the cache. If the cache is at capacity, the least
// recently used entry is evicted.
func (c *lruCertCache) Put(key string, cert *tls.Certificate) {
	c.mu.Lock()
	defer c.mu.Unlock()

	if e, ok := c.entries[key]; ok {
		e.cert = cert
		c.moveToFront(e)
		return
	}

	e := &lruEntry{key: key, cert: cert}
	c.entries[key] = e
	c.pushFront(e)

	if len(c.entries) > c.capacity {
		c.removeTail()
	}
}

func (c *lruCertCache) moveToFront(e *lruEntry) {
	if c.head == e {
		return
	}
	c.unlink(e)
	c.pushFront(e)
}

func (c *lruCertCache) pushFront(e *lruEntry) {
	e.prev = nil
	e.next = c.head
	if c.head != nil {
		c.head.prev = e
	}
	c.head = e
	if c.tail == nil {
		c.tail = e
	}
}

func (c *lruCertCache) unlink(e *lruEntry) {
	if e.prev != nil {
		e.prev.next = e.next
	} else {
		c.head = e.next
	}
	if e.next != nil {
		e.next.prev = e.prev
	} else {
		c.tail = e.prev
	}
	e.prev = nil
	e.next = nil
}

func (c *lruCertCache) removeTail() {
	if c.tail == nil {
		return
	}
	e := c.tail
	c.unlink(e)
	delete(c.entries, e.key)
}

// CA manages the root certificate authority used for TLS MITM interception.
// leafCache uses an LRU to bound memory: the sync.Map it replaced grew without
// limit, which causes OOM on long-running proxy sessions that see many unique
// hosts (each entry holds a full tls.Certificate with DER chain).
type CA struct {
	cert    *x509.Certificate
	key     *ecdsa.PrivateKey
	certPEM []byte
	keyPEM  []byte

	leafCache *lruCertCache
}

// LoadOrCreateCA loads an existing CA from dir, or creates a new one.
func LoadOrCreateCA(dir string) (*CA, error) {
	if err := os.MkdirAll(dir, 0700); err != nil {
		return nil, fmt.Errorf("create CA directory: %w", err)
	}
	// MkdirAll leaves an existing directory's mode alone; the CA key and
	// everything stored beside it should not be readable by other users.
	_ = os.Chmod(dir, 0700)

	certPath := filepath.Join(dir, "ca.pem")
	keyPath := filepath.Join(dir, "ca-key.pem")

	// Try loading existing CA
	if _, err := os.Stat(certPath); err == nil {
		return loadCA(certPath, keyPath)
	}

	// Generate new CA
	ca, err := generateCA()
	if err != nil {
		return nil, err
	}

	// Save to disk
	if err := os.WriteFile(certPath, ca.certPEM, 0644); err != nil {
		return nil, fmt.Errorf("write CA cert: %w", err)
	}
	if err := os.WriteFile(keyPath, ca.keyPEM, 0600); err != nil {
		return nil, fmt.Errorf("write CA key: %w", err)
	}

	return ca, nil
}

func loadCA(certPath, keyPath string) (*CA, error) {
	certPEM, err := os.ReadFile(certPath)
	if err != nil {
		return nil, fmt.Errorf("read CA cert: %w", err)
	}
	keyPEM, err := os.ReadFile(keyPath)
	if err != nil {
		return nil, fmt.Errorf("read CA key: %w", err)
	}

	certBlock, _ := pem.Decode(certPEM)
	if certBlock == nil {
		return nil, fmt.Errorf("failed to decode CA cert PEM")
	}
	cert, err := x509.ParseCertificate(certBlock.Bytes)
	if err != nil {
		return nil, fmt.Errorf("parse CA cert: %w", err)
	}

	keyBlock, _ := pem.Decode(keyPEM)
	if keyBlock == nil {
		return nil, fmt.Errorf("failed to decode CA key PEM")
	}
	key, err := x509.ParseECPrivateKey(keyBlock.Bytes)
	if err != nil {
		return nil, fmt.Errorf("parse CA key: %w", err)
	}

	return &CA{
		cert:      cert,
		key:       key,
		certPEM:   certPEM,
		keyPEM:    keyPEM,
		leafCache: newLRUCertCache(config.MaxLeafCertCacheSize),
	}, nil
}

func generateCA() (*CA, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, fmt.Errorf("generate CA key: %w", err)
	}

	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	if err != nil {
		return nil, fmt.Errorf("generate serial: %w", err)
	}

	template := &x509.Certificate{
		SerialNumber: serial,
		Subject: pkix.Name{
			Organization: []string{"pry Proxy"},
			CommonName:   "pry CA",
		},
		NotBefore:             time.Now().Add(-24 * time.Hour),
		NotAfter:              time.Now().Add(10 * 365 * 24 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
		MaxPathLen:            1,
	}

	certDER, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		return nil, fmt.Errorf("create CA cert: %w", err)
	}

	cert, err := x509.ParseCertificate(certDER)
	if err != nil {
		return nil, fmt.Errorf("parse generated CA cert: %w", err)
	}

	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: certDER})
	keyDER, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		return nil, fmt.Errorf("marshal CA key: %w", err)
	}
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})

	return &CA{
		cert:      cert,
		key:       key,
		certPEM:   certPEM,
		keyPEM:    keyPEM,
		leafCache: newLRUCertCache(config.MaxLeafCertCacheSize),
	}, nil
}

// GenerateCert creates a TLS certificate for the given hostname,
// signed by this CA. Results are cached per host and rotated before expiry.
func (ca *CA) GenerateCert(host string) (*tls.Certificate, error) {
	if cached, ok := ca.leafCache.Get(host); ok {
		if cached.Leaf == nil || time.Now().Add(time.Hour).Before(cached.Leaf.NotAfter) {
			return cached, nil
		}
	}

	leafKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, fmt.Errorf("generate leaf key: %w", err)
	}

	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	if err != nil {
		return nil, fmt.Errorf("generate serial: %w", err)
	}

	template := &x509.Certificate{
		SerialNumber: serial,
		Subject: pkix.Name{
			Organization: []string{"pry Proxy"},
			CommonName:   host,
		},
		NotBefore: time.Now().Add(-1 * time.Hour),
		NotAfter:  time.Now().Add(24 * time.Hour),
		KeyUsage:  x509.KeyUsageDigitalSignature,
		ExtKeyUsage: []x509.ExtKeyUsage{
			x509.ExtKeyUsageServerAuth,
		},
	}
	if ip := net.ParseIP(strings.Trim(host, "[]")); ip != nil {
		template.IPAddresses = []net.IP{ip}
	} else {
		template.DNSNames = []string{host}
	}

	leafDER, err := x509.CreateCertificate(rand.Reader, template, ca.cert, &leafKey.PublicKey, ca.key)
	if err != nil {
		return nil, fmt.Errorf("create leaf cert: %w", err)
	}
	parsedLeaf, _ := x509.ParseCertificate(leafDER)

	tlsCert := &tls.Certificate{
		Certificate: [][]byte{leafDER, ca.cert.Raw},
		PrivateKey:  leafKey,
		Leaf:        parsedLeaf,
	}

	ca.leafCache.Put(host, tlsCert)
	return tlsCert, nil
}

// CertPEM returns the CA certificate in PEM format.
func (ca *CA) CertPEM() []byte {
	return ca.certPEM
}
