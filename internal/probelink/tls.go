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
// handshake: revocation is never skipped. The file may hold more CRLs (PEM
// blocks): each intermediate CA in the healer's chain whose issuer has one
// there must not be listed in it either, so an intermediate revoked by the
// CA above it is refused (one whose issuer has none there is not checked).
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

// NotRevoked checks a verified chain against the CRLs in crlFile, as of
// now; see ClientTLSWithCRL. The healer's certificate needs a CRL from its
// issuer; each intermediate CA below the pinned one is checked against its
// issuer's CRL when the file holds one. One verified chain that passes is
// enough; otherwise the first chain's error is returned.
func NotRevoked(crlFile string, chains [][]*x509.Certificate, now time.Time) error {
	if len(chains) == 0 {
		return errors.New("revocation: no verified chain to the CA")
	}
	crls, err := readCRLs(crlFile)
	if err != nil {
		return fmt.Errorf("revocation: CRL: %w", err)
	}
	var first error
	for _, chain := range chains {
		err := chainNotRevoked(crls, chain, now)
		if err == nil {
			return nil
		}
		if first == nil {
			first = err
		}
	}
	return first
}

// chainNotRevoked checks each certificate of chain but the last (the pinned
// CA) against the first CRL from its issuer; the healer's own certificate
// must have one.
func chainNotRevoked(crls []*x509.RevocationList, chain []*x509.Certificate, now time.Time) error {
	if len(chain) < 2 {
		return errors.New("revocation: no verified chain to the CA")
	}
	for i, cert := range chain[:len(chain)-1] {
		what := "the healer certificate"
		if i > 0 {
			what = fmt.Sprintf("the intermediate CA %q", cert.Subject.CommonName)
		}
		issuer := chain[i+1]
		var crl *x509.RevocationList
		for _, c := range crls {
			if bytes.Equal(c.RawIssuer, issuer.RawSubject) {
				crl = c
				break
			}
		}
		if crl == nil {
			if i == 0 {
				return errors.New("revocation: the CRL is not from the healer certificate's issuer")
			}
			continue
		}
		if err := crl.CheckSignatureFrom(issuer); err != nil {
			return fmt.Errorf("revocation: CRL signature: %w", err)
		}
		if !crl.NextUpdate.IsZero() && now.After(crl.NextUpdate) {
			return fmt.Errorf("revocation: the CRL expired at %s", crl.NextUpdate.UTC().Format(time.RFC3339))
		}
		for _, r := range crl.RevokedCertificateEntries {
			if r.SerialNumber != nil && r.SerialNumber.Cmp(cert.SerialNumber) == 0 {
				return fmt.Errorf("revocation: %s is revoked", what)
			}
		}
	}
	return nil
}

// readCRLs reads the CRLs in path: PEM blocks, each an X509 CRL, or else one
// DER CRL.
func readCRLs(path string) ([]*x509.RevocationList, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	block, rest := pem.Decode(data)
	if block == nil {
		crl, err := x509.ParseRevocationList(data)
		if err != nil {
			return nil, err
		}
		return []*x509.RevocationList{crl}, nil
	}
	var crls []*x509.RevocationList
	for ; block != nil; block, rest = pem.Decode(rest) {
		if block.Type != "X509 CRL" {
			return nil, fmt.Errorf("a PEM %q block, not X509 CRL", block.Type)
		}
		crl, err := x509.ParseRevocationList(block.Bytes)
		if err != nil {
			return nil, err
		}
		crls = append(crls, crl)
	}
	return crls, nil
}
