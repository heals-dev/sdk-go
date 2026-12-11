package probelink

import (
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"os"
)

// Groups is the key exchange of the probe-link TLS profile: the P-384 +
// ML-KEM-1024 hybrid (RFC 10024) only, so the probe never falls back to a
// classical group. The healer's HealProtocol.TLS offers it first
// (NSA PP-26-4956, CNSA 2.0).
var Groups = []tls.CurveID{tls.SecP384r1MLKEM1024}

// Profile returns the TLS settings for probe links: TLS 1.3 only, the hybrid
// post-quantum group only. Go doesn't let TLS 1.3 cipher suites be
// configured; the healer only accepts TLS_AES_256_GCM_SHA384. Certificates
// may be ML-DSA-87 (CNSA 2.0) or P-384; ML-DSA keys must be seed-only PKCS#8
// (tools/dev/certs.sh writes them so).
func Profile() *tls.Config {
	return &tls.Config{
		MinVersion:       tls.VersionTLS13,
		MaxVersion:       tls.VersionTLS13,
		CurvePreferences: Groups,
	}
}

// ClientTLS loads a client certificate and the CA that pins the healer.
func ClientTLS(certFile, keyFile, caFile string) (*tls.Config, error) {
	cert, err := tls.LoadX509KeyPair(certFile, keyFile)
	if err != nil {
		return nil, fmt.Errorf("client certificate: %w", err)
	}
	pem, err := os.ReadFile(caFile)
	if err != nil {
		return nil, fmt.Errorf("CA: %w", err)
	}
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(pem) {
		return nil, errors.New("CA: no certificates found")
	}
	cfg := Profile()
	cfg.Certificates = []tls.Certificate{cert}
	cfg.RootCAs = roots
	return cfg, nil
}
