// Package heals is the heals probe for Go services: register the remedies
// your service allows, report what goes wrong, and the healer can run those
// remedies, signed and checked here first.
//
//	probe, err := heals.New(heals.Config{
//		Patient:    "checkout",
//		Healer:     "healer.internal:7443",
//		TLS:        tlsConfig, // heals.ClientTLS(cert, key, ca)
//		HealerKeys: []string{"/etc/heals/healer.pub.json"},
//	})
//	probe.Remedy(heals.Remedy{
//		Name: "quarantine_message", Level: 2, Reversibility: heals.Reversible,
//		Description: "Move the head of the queue to the dead-letter list.",
//		Apply:       orders.QuarantineHead,
//		Rollback:    orders.Restore,
//	})
//	probe.Start(ctx)
//	probe.Crash("worker", "orders", err)
//
// The probe dials out to the healer (the service opens no port), streams
// signals with delivery acknowledgements, and runs a treatment step only
// after the admission checks every heals probe runs, in the same order: a
// valid signature from a pinned healer key, this patient, not expired, not
// replayed, a registered remedy, the kill switch off, within the rate limit,
// and the remedy's own validation.
package heals

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"log/slog"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/heals-dev/sdk-go/internal/admission"
	healsv1 "github.com/heals-dev/sdk-go/internal/healsv1"
	link "github.com/heals-dev/sdk-go/internal/probelink"
)

// Version of this SDK, sent in Hello.
const Version = "0.1.0"

// Config for a probe.
type Config struct {
	Patient    string      // the service's patient name
	Healer     string      // host:port of the healer
	TLS        *tls.Config // mutual TLS (ClientTLS); nil means plaintext, allowed only to a loopback healer
	HealerKeys []string    // public key files of the healer to pin; without them no treatment runs
	KillSwitch bool        // start with treatments refused

	MaxTreatmentsPerMinute int           // local rate limit (steps run or refused by Validate); default 6
	RemedyTimeout          time.Duration // deadline for one remedy; default 10 s
	Log                    *slog.Logger

	// Link tuning; zero values take the defaults.
	FlushEvery time.Duration
	MaxBuffer  int
	MaxPending int
	MinBackoff time.Duration
	MaxBackoff time.Duration
}

// Probe is one service's connection to heals.
type Probe struct {
	cfg  Config
	keys map[string]admission.Key

	mu       sync.Mutex
	remedies map[string]Remedy
	started  bool
	link     *link.Link
	exec     *executor
}

// New checks the config and reads the pinned healer keys.
func New(cfg Config) (*Probe, error) {
	if cfg.Patient == "" || cfg.Healer == "" {
		return nil, errors.New("heals: Config.Patient and Config.Healer are required")
	}
	if !utf8.ValidString(cfg.Patient) {
		return nil, errors.New("heals: Config.Patient must be valid UTF-8")
	}
	if cfg.TLS == nil {
		if err := link.CheckPlaintext(cfg.Healer); err != nil {
			return nil, fmt.Errorf("heals: %w", err)
		}
	}
	if cfg.Log == nil {
		cfg.Log = slog.Default()
	}
	keys := map[string]admission.Key{}
	if len(cfg.HealerKeys) > 0 {
		var err error
		if keys, err = admission.ReadPinned(cfg.HealerKeys...); err != nil {
			return nil, fmt.Errorf("heals: healer keys: %w", err)
		}
	}
	return &Probe{cfg: cfg, keys: keys, remedies: map[string]Remedy{}}, nil
}

// Remedy registers a remedy the healer may ask for. Register them all
// before Start: the list goes to the healer in Hello.
func (p *Probe) Remedy(r Remedy) error {
	if err := r.check(); err != nil {
		return err
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.started {
		return errors.New("heals: register remedies before Start")
	}
	if _, dup := p.remedies[r.Name]; dup {
		return fmt.Errorf("heals: remedy %q registered twice", r.Name)
	}
	p.remedies[r.Name] = r
	return nil
}

// Start connects to the healer in the background and keeps reconnecting
// until ctx is done. Signals reported before the link is up are buffered.
func (p *Probe) Start(ctx context.Context) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.started {
		return
	}
	p.started = true
	p.exec = newExecutor(p.cfg, p.keys, p.remedies)
	descs := make([]*healsv1.RemedyDescriptor, 0, len(p.remedies))
	for _, name := range sortedNames(p.remedies) {
		descs = append(descs, p.remedies[name].descriptor())
	}
	p.link = link.New(link.Config{
		Addr: p.cfg.Healer, Patient: p.cfg.Patient, ProbeVersion: Version, ProbeKind: "sdk-go",
		TLS: p.cfg.TLS, Log: p.cfg.Log, Remedies: descs, Treat: p.exec.handle, Undelivered: p.exec.undelivered,
		FlushEvery: p.cfg.FlushEvery, MaxBuffer: p.cfg.MaxBuffer, MaxPending: p.cfg.MaxPending,
		MinBackoff: p.cfg.MinBackoff, MaxBackoff: p.cfg.MaxBackoff,
	})
	go p.link.Run(ctx)
}

// SetKillSwitch turns the local kill switch on or off. With it on, no
// treatment from the healer runs here, whatever its signature.
func (p *Probe) SetKillSwitch(on bool) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.cfg.KillSwitch = on
	if p.exec != nil {
		p.exec.setKillSwitch(on)
	}
}

// Status is the link's state: "disconnected", "connecting" or "ready", and
// how many batches wait for an acknowledgement.
type Status struct {
	State    string
	Session  string
	Buffered int
	Pending  int
}

// Status reports the link.
func (p *Probe) Status() Status {
	p.mu.Lock()
	l := p.link
	p.mu.Unlock()
	if l == nil {
		return Status{State: "disconnected"}
	}
	s := l.Stats()
	return Status{State: s.Status, Session: s.Session, Buffered: s.Buffered, Pending: s.Pending}
}

// HealerID is the identity the healer's certificate must carry, as a URI
// SAN, by default.
const HealerID = link.HealerID

// ClientTLS loads a client certificate and the CA that pins the healer,
// with the heals TLS profile (TLS 1.3 only, P-384 + ML-KEM-1024 hybrid key
// exchange only). The healer's certificate must chain to the CA, match the
// host name, and carry HealerID as a URI SAN; use VerifyHealer for another
// identity.
func ClientTLS(certFile, keyFile, caFile string) (*tls.Config, error) {
	return link.ClientTLS(certFile, keyFile, caFile)
}

// ClientTLSWithCRL is ClientTLS that also refuses a healer certificate the
// CA has revoked: crlFile (PEM or DER, signed by the CA that issued the
// healer's certificate) is read again on every connection, and one that
// can't be read or trusted, or is past its next update, fails the
// connection. The file may hold more CRLs (PEM blocks): an intermediate CA
// in the healer's chain is refused when its issuer's CRL there lists it.
func ClientTLSWithCRL(certFile, keyFile, caFile, crlFile string) (*tls.Config, error) {
	return link.ClientTLSWithCRL(certFile, keyFile, caFile, crlFile)
}

// VerifyHealer returns a VerifyConnection hook that requires id, instead of
// HealerID, in the healer's certificate:
//
//	cfg.VerifyConnection = heals.VerifyHealer("spiffe://example.org/healer")
func VerifyHealer(id string) func(tls.ConnectionState) error { return link.VerifyHealer(id) }
