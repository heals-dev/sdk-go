package probelink

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	healsv1 "github.com/heals-dev/sdk-go/internal/healsv1"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/peer"
)

// testCA is a throwaway CA with the profile's algorithms: P-384 with SHA-384
// signatures, or ML-DSA-87 (CNSA 2.0).
type testCA struct {
	cert *x509.Certificate
	key  crypto.Signer
	alg  string
	dir  string
}

func newKey(t *testing.T, alg string) (crypto.Signer, x509.SignatureAlgorithm) {
	t.Helper()
	switch alg {
	case "mldsa87":
		key, err := mldsa.GenerateKey(mldsa.MLDSA87())
		if err != nil {
			t.Fatal(err)
		}
		return key, x509.MLDSA87
	default:
		key, _ := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
		return key, x509.ECDSAWithSHA384
	}
}

func newCA(t *testing.T) *testCA { return newCAWith(t, "p384") }

func newCAWith(t *testing.T, alg string) *testCA {
	t.Helper()
	key, sig := newKey(t, alg)
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "heals test CA"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		SignatureAlgorithm: sig,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, key.Public(), key)
	if err != nil {
		t.Fatal(err)
	}
	cert, _ := x509.ParseCertificate(der)
	ca := &testCA{cert: cert, key: key, alg: alg, dir: t.TempDir()}
	ca.write(t, "ca.crt", "CERTIFICATE", der)
	return ca
}

func (ca *testCA) write(t *testing.T, name, kind string, der []byte) string {
	t.Helper()
	path := filepath.Join(ca.dir, name)
	if err := os.WriteFile(path, pem.EncodeToMemory(&pem.Block{Type: kind, Bytes: der}), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

// leaf issues a certificate (the CA's algorithm) for DNS name host and/or a SPIFFE URI.
func (ca *testCA) leaf(t *testing.T, name, host, uri string) (certFile, keyFile string) {
	t.Helper()
	key, sig := newKey(t, ca.alg)
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(time.Now().UnixNano()), Subject: pkix.Name{CommonName: name},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		KeyUsage:           x509.KeyUsageDigitalSignature,
		ExtKeyUsage:        []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth},
		SignatureAlgorithm: sig,
	}
	if host != "" {
		tmpl.DNSNames = []string{host}
	}
	if uri != "" {
		u, _ := url.Parse(uri)
		tmpl.URIs = []*url.URL{u}
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, ca.cert, key.Public(), ca.key)
	if err != nil {
		t.Fatal(err)
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	return ca.write(t, name+".crt", "CERTIFICATE", der), ca.write(t, name+".key", "PRIVATE KEY", keyDER)
}

// tlsHealer accepts Hello and reports the negotiated TLS state of each stream.
type tlsHealer struct {
	healsv1.UnimplementedProbeLinkServer
	states chan tls.ConnectionState
	serial *big.Int // of its certificate
}

func (h *tlsHealer) Connect(stream grpc.BidiStreamingServer[healsv1.ProbeMessage, healsv1.HealerMessage]) error {
	if p, ok := peer.FromContext(stream.Context()); ok {
		if info, ok := p.AuthInfo.(credentials.TLSInfo); ok {
			h.states <- info.State
		}
	}
	msg, err := stream.Recv()
	if err != nil {
		return nil
	}
	w := &healsv1.Welcome{SessionId: sessionFor(msg.GetHello(), "tls"), MaxBatchSize: 10, HeartbeatSeconds: 60}
	_ = stream.Send(&healsv1.HealerMessage{Body: &healsv1.HealerMessage_Welcome{Welcome: w}})
	<-stream.Context().Done()
	return nil
}

func startTLSHealer(t *testing.T, ca *testCA) (*tlsHealer, string) {
	t.Helper()
	return startTLSHealerAs(t, ca, HealerID)
}

// startTLSHealerAs starts a healer whose certificate (for localhost, from
// ca) carries uri as its URI SAN, or none.
func startTLSHealerAs(t *testing.T, ca *testCA, uri string) (*tlsHealer, string) {
	t.Helper()
	certFile, keyFile := ca.leaf(t, "healer", "localhost", uri)
	cert, err := tls.LoadX509KeyPair(certFile, keyFile)
	if err != nil {
		t.Fatal(err)
	}
	clients := x509.NewCertPool()
	clients.AddCert(ca.cert)
	cfg := Profile()
	cfg.Certificates = []tls.Certificate{cert}
	cfg.ClientCAs = clients
	cfg.ClientAuth = tls.RequireAndVerifyClientCert

	lis, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	h := &tlsHealer{states: make(chan tls.ConnectionState, 4), serial: cert.Leaf.SerialNumber}
	srv := grpc.NewServer(grpc.Creds(credentials.NewTLS(cfg)))
	healsv1.RegisterProbeLinkServer(srv, h)
	go func() { _ = srv.Serve(lis) }()
	t.Cleanup(srv.Stop)
	return h, lis.Addr().String()
}

func TestProfileIsTLS13WithHybridPQOnly(t *testing.T) {
	p := Profile()
	if p.MinVersion != tls.VersionTLS13 || p.MaxVersion != tls.VersionTLS13 {
		t.Errorf("versions: %x-%x", p.MinVersion, p.MaxVersion)
	}
	if len(p.CurvePreferences) != 1 || p.CurvePreferences[0] != tls.SecP384r1MLKEM1024 {
		t.Errorf("groups: %v", p.CurvePreferences)
	}
}

func TestMutualTLSNegotiatesHybridPostQuantumKeyExchange(t *testing.T) {
	for _, alg := range []string{"p384", "mldsa87"} {
		t.Run(alg, func(t *testing.T) { mutualTLS(t, alg) })
	}
}

func mutualTLS(t *testing.T, alg string) {
	ca := newCAWith(t, alg)
	h, addr := startTLSHealer(t, ca)
	certFile, keyFile := ca.leaf(t, "probe", "", "spiffe://heals.dev/probe/k8s")

	tlsCfg, err := ClientTLS(certFile, keyFile, filepath.Join(ca.dir, "ca.crt"))
	if err != nil {
		t.Fatal(err)
	}
	tlsCfg.ServerName = "localhost"
	cfg := testConfig(addr)
	cfg.TLS = tlsCfg
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	l := New(cfg)
	go l.Run(ctx)

	select {
	case st := <-h.states:
		if st.Version != tls.VersionTLS13 {
			t.Errorf("version: %x", st.Version)
		}
		if st.CurveID != tls.SecP384r1MLKEM1024 {
			t.Errorf("key exchange: got %v, want SecP384r1MLKEM1024", st.CurveID)
		}
		if len(st.PeerCertificates) == 0 || st.PeerCertificates[0].URIs[0].String() != "spiffe://heals.dev/probe/k8s" {
			t.Errorf("client identity not presented")
		} else if alg == "mldsa87" && st.PeerCertificates[0].PublicKeyAlgorithm != x509.MLDSA {
			t.Errorf("client key: got %v, want ML-DSA", st.PeerCertificates[0].PublicKeyAlgorithm)
		}
	case <-time.After(5 * time.Second):
		t.Fatalf("no TLS connection; link stats %+v", l.Stats())
	}
	waitStatus(t, l, "ready")
}

// A server that offers only classical P-384 (CNSA 1.0) gets no connection:
// the probe never falls back to a key exchange without ML-KEM-1024.
func TestAServerWithoutMLKEM1024IsRefused(t *testing.T) {
	ca := newCA(t)
	certFile, keyFile := ca.leaf(t, "healer", "localhost", HealerID)
	cert, err := tls.LoadX509KeyPair(certFile, keyFile)
	if err != nil {
		t.Fatal(err)
	}
	lis, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{
		MinVersion:       tls.VersionTLS13,
		Certificates:     []tls.Certificate{cert},
		CurvePreferences: []tls.CurveID{tls.CurveP384},
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = lis.Close() })
	errs := make(chan error, 4)
	go func() {
		for {
			c, err := lis.Accept()
			if err != nil {
				return
			}
			errs <- c.(*tls.Conn).Handshake()
			_ = c.Close()
		}
	}()

	clientCert, clientKey := ca.leaf(t, "probe", "", "spiffe://heals.dev/patient/checkout")
	tlsCfg, err := ClientTLS(clientCert, clientKey, filepath.Join(ca.dir, "ca.crt"))
	if err != nil {
		t.Fatal(err)
	}
	tlsCfg.ServerName = "localhost"
	cfg := testConfig(lis.Addr().String())
	cfg.TLS = tlsCfg
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	l := New(cfg)
	go l.Run(ctx)

	select {
	case err := <-errs:
		if err == nil || !strings.Contains(err.Error(), "no key exchanges supported by both client and server") {
			t.Fatalf("handshake: got %v, want no common key exchange group", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("the probe never tried to connect")
	}
	if l.Stats().Status == "ready" {
		t.Fatal("connected without ML-KEM-1024")
	}
}

func TestHealerRefusesAProbeWithoutACertificate(t *testing.T) {
	ca := newCA(t)
	h, addr := startTLSHealer(t, ca)

	roots := x509.NewCertPool()
	roots.AddCert(ca.cert)
	noCert := Profile()
	noCert.RootCAs = roots
	noCert.ServerName = "localhost"

	cfg := testConfig(addr)
	cfg.TLS = noCert
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	l := New(cfg)
	go l.Run(ctx)

	time.Sleep(500 * time.Millisecond)
	if l.Stats().Status == "ready" {
		t.Fatal("a probe without a client certificate must not get a session")
	}
	select {
	case <-h.states:
		t.Fatal("handler reached without a client certificate")
	default:
	}
}

func TestClientTLSErrors(t *testing.T) {
	if _, err := ClientTLS("/nope.crt", "/nope.key", "/nope.ca"); err == nil {
		t.Error("missing certificate: want an error")
	}
	ca := newCA(t)
	certFile, keyFile := ca.leaf(t, "p", "", "spiffe://heals.dev/probe/x")
	if _, err := ClientTLS(certFile, keyFile, "/nope.ca"); err == nil {
		t.Error("missing CA: want an error")
	}
	empty := filepath.Join(ca.dir, "empty.pem")
	_ = os.WriteFile(empty, []byte("not pem"), 0o600)
	if _, err := ClientTLS(certFile, keyFile, empty); err == nil {
		t.Error("CA without certificates: want an error")
	}
}

// A certificate from the healer's CA, for the right host name, is not enough:
// it must also carry the healer's identity.
func TestAServerWithoutTheHealerIdentityIsRefused(t *testing.T) {
	for _, uri := range []string{"", "spiffe://heals.dev/patient/checkout"} {
		ca := newCA(t)
		h, addr := startTLSHealerAs(t, ca, uri)
		certFile, keyFile := ca.leaf(t, "probe", "", "spiffe://heals.dev/probe/k8s")
		tlsCfg, err := ClientTLS(certFile, keyFile, filepath.Join(ca.dir, "ca.crt"))
		if err != nil {
			t.Fatal(err)
		}
		tlsCfg.ServerName = "localhost"
		conn, err := tls.Dial("tcp", addr, tlsCfg)
		if err == nil {
			_ = conn.Close()
			t.Fatalf("uri %q: connected to a server that is not the healer", uri)
		}
		if !strings.Contains(err.Error(), "healer identity") {
			t.Fatalf("uri %q: got %v, want a healer identity error", uri, err)
		}
		select {
		case <-h.states:
			t.Fatalf("uri %q: the stream reached the server", uri)
		case <-time.After(100 * time.Millisecond):
		}
	}
}

func TestVerifyHealerTakesAnotherIdentity(t *testing.T) {
	ca := newCA(t)
	_, addr := startTLSHealerAs(t, ca, "spiffe://example.org/healer")
	certFile, keyFile := ca.leaf(t, "probe", "", "spiffe://heals.dev/probe/k8s")
	tlsCfg, err := ClientTLS(certFile, keyFile, filepath.Join(ca.dir, "ca.crt"))
	if err != nil {
		t.Fatal(err)
	}
	tlsCfg.ServerName = "localhost"
	tlsCfg.VerifyConnection = VerifyHealer("spiffe://example.org/healer")
	conn, err := tls.Dial("tcp", addr, tlsCfg)
	if err != nil {
		t.Fatal(err)
	}
	_ = conn.Close()
}

// crl writes a CRL from ca revoking serials, valid until next, as PEM or DER.
func (ca *testCA) crl(t *testing.T, name string, next time.Time, der bool, serials ...*big.Int) string {
	t.Helper()
	tmpl := &x509.RevocationList{Number: big.NewInt(time.Now().UnixNano()), ThisUpdate: time.Now().Add(-time.Minute), NextUpdate: next}
	for _, s := range serials {
		tmpl.RevokedCertificateEntries = append(tmpl.RevokedCertificateEntries, x509.RevocationListEntry{SerialNumber: s, RevocationTime: time.Now()})
	}
	raw, err := x509.CreateRevocationList(rand.Reader, tmpl, ca.cert, ca.key)
	if err != nil {
		t.Fatal(err)
	}
	if der {
		path := filepath.Join(ca.dir, name)
		if err := os.WriteFile(path, raw, 0o600); err != nil {
			t.Fatal(err)
		}
		return path
	}
	return ca.write(t, name, "X509 CRL", raw)
}

// With a CRL, a healer certificate the CA revoked is refused; a CRL that
// can't be trusted (another CA's, expired, gone, not a CRL) refuses the
// connection too, and the CRL is read again on every handshake.
func TestClientTLSWithCRLRefusesARevokedHealer(t *testing.T) {
	ca, other := newCA(t), newCA(t)
	h, addr := startTLSHealer(t, ca)
	certFile, keyFile := ca.leaf(t, "probe", "", "spiffe://heals.dev/probe/k8s")
	hour := time.Now().Add(time.Hour)
	crlFile := filepath.Join(ca.dir, "current.crl")
	use := func(path string) {
		t.Helper()
		data, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(crlFile, data, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	use(ca.crl(t, "empty.crl", hour, false))
	cfg, err := ClientTLSWithCRL(certFile, keyFile, filepath.Join(ca.dir, "ca.crt"), crlFile)
	if err != nil {
		t.Fatal(err)
	}
	cfg.ServerName = "localhost"
	dial := func() error {
		conn, err := tls.Dial("tcp", addr, cfg)
		if err == nil {
			_ = conn.Close()
		}
		return err
	}
	if err := dial(); err != nil {
		t.Fatalf("CRL without the healer: %v", err)
	}
	use(ca.crl(t, "other.crl", hour, true, big.NewInt(42)))
	if err := dial(); err != nil {
		t.Fatalf("DER CRL without the healer: %v", err)
	}
	for name, path := range map[string]string{
		"revoked":       ca.crl(t, "revoked.crl", hour, false, h.serial),
		"revoked (DER)": ca.crl(t, "revoked.der", hour, true, big.NewInt(42), h.serial),
		"another CA's":  other.crl(t, "foreign.crl", hour, false),
		"expired":       ca.crl(t, "stale.crl", time.Now().Add(-time.Second), false),
		"not a CRL":     filepath.Join(ca.dir, "ca.crt"),
	} {
		use(path)
		if err := dial(); err == nil || !strings.Contains(err.Error(), "revocation") {
			t.Fatalf("%s: got %v, want a revocation error", name, err)
		}
	}
	// Another identity (VerifyHealer) keeps the revocation check.
	use(ca.crl(t, "revoked2.crl", hour, false, h.serial))
	cfg.VerifyConnection = VerifyHealer(HealerID)
	if err := dial(); err == nil || !strings.Contains(err.Error(), "revoked") {
		t.Fatalf("with VerifyHealer: got %v, want revoked", err)
	}
	if err := os.Remove(crlFile); err != nil {
		t.Fatal(err)
	}
	if err := dial(); err == nil || !strings.Contains(err.Error(), "revocation") {
		t.Fatalf("CRL gone: got %v", err)
	}
	if _, err := ClientTLSWithCRL(certFile, keyFile, filepath.Join(ca.dir, "ca.crt"), crlFile); err == nil {
		t.Fatal("a missing CRL file: want an error")
	}
}

// The link never resumes a TLS session, even with a session cache in its
// config: a resumed handshake skips the certificate checks, the CRL among
// them, so each connection makes a full one.
func TestTheLinkNeverResumesATLSSession(t *testing.T) {
	ca := newCA(t)
	h, addr := startTLSHealer(t, ca)
	certFile, keyFile := ca.leaf(t, "probe", "", "spiffe://heals.dev/probe/k8s")
	tlsCfg, err := ClientTLS(certFile, keyFile, filepath.Join(ca.dir, "ca.crt"))
	if err != nil {
		t.Fatal(err)
	}
	tlsCfg.ServerName = "localhost"
	tlsCfg.ClientSessionCache = tls.NewLRUClientSessionCache(8)
	cfg := testConfig(addr)
	cfg.TLS = tlsCfg
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	l := New(cfg)
	l.maxAge = 200 * time.Millisecond // so it reconnects
	go l.Run(ctx)

	for i := range 3 {
		select {
		case st := <-h.states:
			if st.DidResume {
				t.Fatalf("connection %d resumed a TLS session", i+1)
			}
		case <-time.After(10 * time.Second):
			t.Fatalf("connection %d never came", i+1)
		}
	}
}

// intermediate issues an intermediate CA under ca, with this serial.
func (ca *testCA) intermediate(t *testing.T, serial int64) *testCA {
	t.Helper()
	key, sig := newKey(t, ca.alg)
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(serial), Subject: pkix.Name{CommonName: "heals test intermediate"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		SignatureAlgorithm: sig,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, ca.cert, key.Public(), ca.key)
	if err != nil {
		t.Fatal(err)
	}
	cert, _ := x509.ParseCertificate(der)
	return &testCA{cert: cert, key: key, alg: ca.alg, dir: ca.dir}
}

// With an intermediate CA, the CRL file may hold the root's CRL too: an
// intermediate the root has revoked is refused, though the intermediate's
// own CRL doesn't list the healer. Without the root's CRL the intermediate
// is not checked, and the healer is still checked against its issuer's.
func TestARevokedIntermediateCAIsRefused(t *testing.T) {
	root := newCA(t)
	inter := root.intermediate(t, 9)
	leafFile, _ := inter.leaf(t, "healer", "localhost", HealerID)
	data, err := os.ReadFile(leafFile)
	if err != nil {
		t.Fatal(err)
	}
	block, _ := pem.Decode(data)
	leaf, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	chains := [][]*x509.Certificate{{leaf, inter.cert, root.cert}}
	hour := time.Now().Add(time.Hour)
	file := filepath.Join(root.dir, "current.crl")
	use := func(paths ...string) {
		t.Helper()
		var all []byte
		for _, p := range paths {
			b, err := os.ReadFile(p)
			if err != nil {
				t.Fatal(err)
			}
			all = append(all, b...)
		}
		if err := os.WriteFile(file, all, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	interCRL := inter.crl(t, "inter.crl", hour, false)
	use(interCRL, root.crl(t, "root.crl", hour, false))
	if err := NotRevoked(file, chains, time.Now()); err != nil {
		t.Fatalf("nothing revoked: %v", err)
	}
	use(interCRL)
	if err := NotRevoked(file, chains, time.Now()); err != nil {
		t.Fatalf("the intermediate's CRL alone: %v", err)
	}
	use(interCRL, root.crl(t, "root-revoked.crl", hour, false, big.NewInt(9)))
	if err := NotRevoked(file, chains, time.Now()); err == nil || !strings.Contains(err.Error(), "intermediate") {
		t.Fatalf("an intermediate the root revoked: got %v", err)
	}
	use(root.crl(t, "root-only.crl", hour, false))
	if err := NotRevoked(file, chains, time.Now()); err == nil {
		t.Fatal("no CRL from the healer's issuer: accepted")
	}
	use(inter.crl(t, "inter-revoked.crl", hour, false, leaf.SerialNumber), root.crl(t, "root2.crl", hour, false))
	if err := NotRevoked(file, chains, time.Now()); err == nil || !strings.Contains(err.Error(), "healer certificate is revoked") {
		t.Fatalf("a revoked healer: got %v", err)
	}
}
