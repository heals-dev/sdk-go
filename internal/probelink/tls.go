package probelink

import (
	"bytes"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"os"
	"time"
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

// HealerID is the identity a healer's certificate carries, as a URI SAN.
const HealerID = "spiffe://heals.dev/healer"

// VerifyHealer returns a tls.Config.VerifyConnection hook that accepts the
// server only if its certificate carries id as a URI SAN. It runs after Go's
// own chain and host name checks, so another certificate from the same CA
// can't stand in for the healer.
func VerifyHealer(id string) func(tls.ConnectionState) error {
	return func(cs tls.ConnectionState) error {
		if len(cs.PeerCertificates) == 0 {
			return errors.New("healer identity: no server certificate")
		}
		for _, u := range cs.PeerCertificates[0].URIs {
			if u.String() == id {
				return nil
			}
		}
		return fmt.Errorf("healer identity: the server certificate does not name %s", id)
	}
}

// ClientTLS loads a client certificate and the CA that pins the healer, and
// requires the healer's identity (HealerID) in its certificate.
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
	cfg.VerifyConnection = VerifyHealer(HealerID)
	return cfg, nil
}

// ClientTLSWithCRL is ClientTLS that also refuses a healer whose certificate
// the CA has revoked. On every handshake it reads crlFile (PEM or DER), so a
// CRL replaced on disk applies from the next connection; the CRL must be
// signed by the CA that issued the healer's certificate and not be past its
// next update. A CRL that can't be read, parsed or trusted fails the
// handshake: revocation is never skipped.
func ClientTLSWithCRL(certFile, keyFile, caFile, crlFile string) (*tls.Config, error) {
	cfg, err := ClientTLS(certFile, keyFile, caFile)
	if err != nil {
		return nil, err
	}
	if _, err := os.ReadFile(crlFile); err != nil {
		return nil, fmt.Errorf("CRL: %w", err)
	}
	// VerifyPeerCertificate, not VerifyConnection: a VerifyHealer hook set
	// for another identity leaves the revocation check in place.
	cfg.VerifyPeerCertificate = func(_ [][]byte, chains [][]*x509.Certificate) error {
		return NotRevoked(crlFile, chains, time.Now())
	}
	return cfg, nil
}

// NotRevoked checks the healer certificate of the verified chains against
// the CRL in crlFile, as of now; see ClientTLSWithCRL.
func NotRevoked(crlFile string, chains [][]*x509.Certificate, now time.Time) error {
	if len(chains) == 0 || len(chains[0]) < 2 {
		return errors.New("revocation: no verified chain to the CA")
	}
	leaf, issuer := chains[0][0], chains[0][1]
	data, err := os.ReadFile(crlFile)
	if err != nil {
		return fmt.Errorf("revocation: CRL: %w", err)
	}
	if block, _ := pem.Decode(data); block != nil {
		if block.Type != "X509 CRL" {
			return fmt.Errorf("revocation: CRL: a PEM %q block, not X509 CRL", block.Type)
		}
		data = block.Bytes
	}
	crl, err := x509.ParseRevocationList(data)
	if err != nil {
		return fmt.Errorf("revocation: CRL: %w", err)
	}
	if !bytes.Equal(crl.RawIssuer, issuer.RawSubject) {
		return errors.New("revocation: the CRL is not from the healer certificate's issuer")
	}
	if err := crl.CheckSignatureFrom(issuer); err != nil {
		return fmt.Errorf("revocation: CRL signature: %w", err)
	}
	if !crl.NextUpdate.IsZero() && now.After(crl.NextUpdate) {
		return fmt.Errorf("revocation: the CRL expired at %s", crl.NextUpdate.UTC().Format(time.RFC3339))
	}
	for _, r := range crl.RevokedCertificateEntries {
		if r.SerialNumber != nil && r.SerialNumber.Cmp(leaf.SerialNumber) == 0 {
			return errors.New("revocation: the healer certificate is revoked")
		}
	}
	return nil
}
