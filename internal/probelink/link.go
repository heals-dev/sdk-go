// Package probelink streams one patient's signals to the healer over the heals
// probe protocol (docs/14-protocol.md): dial out, Hello, wait for Welcome,
// then batches and heartbeats. A bounded buffer holds signals while the healer
// is unreachable; when it is full a signal is dropped and counted (the oldest
// of the fingerprint with the most signals buffered, within the kind and
// source with the most, so one noisy signal can't push out the others, even
// with a subject that varies), and the count goes out with the next batch.
//
// Delivery: when the healer acknowledges batches (protocol 1.2, announced in
// Welcome), each batch carries a batch_id and stays pending until its
// BatchAck. After a reconnect pending batches are sent again, oldest first;
// an ack with retry sends the batch again at the next heartbeat. The healer
// ignores signals it already has. Pending batches are bounded (MaxPending):
// while that many wait no new batch is sent, and signals wait in the buffer,
// where a flood drops its own repeats (evict), so a flood can't push another
// incident's batch out of pending. A batch is sent at
// most MaxBatchSends times: one the healer never acknowledges (it can't
// store it, and ends the stream instead) is then given up and reported as
// dropped too, so it can't hold up the link. Every send counts: after a
// reconnect only the oldest pending batch goes at once, the one the healer
// stopped at, and those behind it go once the healer has acknowledged it, so
// a batch that ends the stream uses up only its own sends. They live in memory, so a restart of the operator loses them.
//
// Fairness: one flush sends at most the signals buffered when it started,
// and treatment results go out first, before and between batches (of a
// flush or a resend), with a heartbeat between them when one is due, so a
// flood of signals can't hold back results, heartbeats or retries.
//
// Treatment results: every result carries the session its step arrived on
// (TreatmentResult.session_id), set here for refusals and the executor's
// results alike. With a healer before 1.4 a result goes out on that session
// only, the only one the healer takes it from. A step that finishes after
// its session ended, or whose result was still queued then, is handed to
// Config.Undelivered (the executor logs it and rolls an applied step back
// locally): the healer marks such a step unknown and freezes the patient.
// A result sent on a session that ends before the healer answered a later
// heartbeat is logged as possibly undelivered (see unconfirmed).
//
// When the healer acknowledges results (protocol 1.4, announced in Welcome)
// each result is kept, from when it is made, until a ResultAck for its
// treatment and step: one sent on a session that then drops, one still
// queued, and one that finishes while the link is down (and the healer of
// the last session spoke 1.4) are kept, not handed to Undelivered. After a
// reconnect, right after Welcome and before any batch, the kept results go
// out again, oldest first and unchanged (session_id still the old session);
// the healer takes them only from the same sender, for the same patient.
// Kept results are bounded (MaxUnackedResults, none older than
// MaxUnackedResultAge) and live in memory. Past the count a kept refusal is
// given up first, then the oldest result; past the age the oldest. One given
// up that was never sent is handed to Undelivered; one that was sent is
// logged as possibly undelivered, as above.
//
// With Config.TLS the link uses mutual TLS with the probe-link profile (TLS
// 1.3, hybrid post-quantum key exchange), checked when each connection is
// made: a session lasts at most MaxSessionAge, so a healer certificate
// revoked or expired meanwhile is checked again within it. Its certificate names the probe
// (spiffe://heals.dev/patient/<name> for an SDK probe, spiffe://heals.dev/probe/<id> for a multi-patient one). Without it the link is plaintext, which the
// healer only accepts on loopback.
package probelink

import (
	"context"
	crand "crypto/rand"
	"crypto/tls"
	"encoding/hex"
	"errors"
	"fmt"
	"log/slog"
	"math/rand/v2"
	"net"
	"net/netip"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unicode/utf8"

	healsv1 "github.com/heals-dev/sdk-go/internal/healsv1"
	"google.golang.org/grpc"
	"google.golang.org/grpc/backoff"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/protobuf/encoding/protowire"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/timestamppb"
)

// ProtocolVersion is the probe protocol version this link speaks.
const ProtocolVersion = "1.4"

// Bounds of one connection: connecting (TCP and TLS) and waiting for the
// Welcome each have a deadline; one send to the healer must complete within
// SendTimeout (a healer that stops reading, or withholds flow-control window,
// ends the session like a lost connection, and the link reconnects with
// backoff); a session with nothing from the healer for IdleHeartbeats
// heartbeat intervals ends the same way (the healer answers each heartbeat);
// a signal over MaxSignalBytes once encoded is dropped and counted
// when it is enqueued; a batch carries at most MaxBatchBytes, and is sent at
// most MaxBatchSends times; a message from the healer may be at most
// MaxRecvBytes. A treatment step needs a few KiB (the healer caps params at
// 4 KiB of JSON), and the limit bounds what one message from a healer
// without the signing key can make the service allocate when it is decoded.
// Its headers and trailers together may be at most MaxHeaderListBytes.
const (
	ConnectTimeout     = 10 * time.Second
	WelcomeTimeout     = 10 * time.Second
	SendTimeout        = 10 * time.Second
	MaxSignalBytes     = 64 << 10
	MaxBatchBytes      = 1 << 20
	MaxBatchSends      = 5
	MaxRecvBytes       = 64 << 10
	MaxHeaderListBytes = 64 << 10
)

// Bounds of the treatment results kept until the healer acknowledges them
// (protocol 1.4): at most MaxUnackedResults, each at most MaxUnackedResultAge
// from when it was kept.
const (
	MaxUnackedResults   = 16
	MaxUnackedResultAge = 10 * time.Minute
)

// IdleHeartbeats is how many heartbeat intervals a session may go without
// any message from the healer, which answers every heartbeat: past it the
// healer, or the path to it, is gone, and the session ends (and the link
// reconnects) instead of reporting ready while signals pile up unacknowledged.
const IdleHeartbeats = 3

// MaxHeartbeat bounds the heartbeat interval a healer's Welcome sets: it
// also sets how long a silent healer keeps the session (IdleHeartbeats of
// them), and how long the probe may send nothing, so the peer that limit
// polices can't turn it off with a huge interval.
const MaxHeartbeat = 60 * time.Second

// heartbeat is the interval a Welcome asks for, within 1 s and MaxHeartbeat.
func heartbeat(w *healsv1.Welcome) time.Duration {
	return min(time.Duration(max(w.GetHeartbeatSeconds(), 1))*time.Second, MaxHeartbeat)
}

// maxRefusalsQueued is how many busy refusals may wait to be sent; past it
// one is dropped and counted (the healer times the step out).
const maxRefusalsQueued = 8

// MaxTreatments is how many treatment steps may be in flight (the executor
// runs them one at a time). A request past
// it is answered REJECTED (rate_limited) without starting any work, so a
// healer can't make the service start unbounded work.
const MaxTreatments = 4

// MaxHealerMessagesPerMinute bounds what the healer may send: past it
// within a minute the probe ends the session and waits the maximum backoff
// before reconnecting, as after a refusal. The minute is the link's, not a
// session's: a healer that ends the session and lets the probe reconnect
// doesn't start it over. A healer sends a
// heartbeat answer, an ack for each batch and its treatment steps, far fewer;
// a flood (a compromised healer, or a holder of its TLS identity without the
// signing key) can't keep the service busy reading and refusing. An ack that
// answers a send of a pending batch, the first since that send, is not
// counted: the probe's own sends set how many of those come (a flood of
// signals sends many batches), and each costs the probe one map lookup.
const MaxHealerMessagesPerMinute = 1000

// MaxSessionAge bounds how long one session lasts: the healer's certificate
// (its chain, expiry and, with ClientTLSWithCRL, the CRL) is checked only
// when a connection is made, so a session ends after at most this long (less
// a random jitter of up to a tenth, so many probes don't reconnect at once)
// and the next connection checks it again. A certificate revoked or expired
// meanwhile so stops being trusted within MaxSessionAge, however the peer
// answers. The session ends once no step of it is in flight and every result
// it sent is confirmed, so the end doesn't make a result undelivered, but no
// later than a tenth past MaxSessionAge whatever is in flight; the probe then
// reconnects at once.
const MaxSessionAge = time.Hour

// errSessionAged ends a session that reached its maximum age.
var errSessionAged = errors.New("the session reached its maximum age")

// errFlooded ends a session whose healer sent more than
// MaxHealerMessagesPerMinute.
var errFlooded = errors.New("the healer sent too many messages")

// Config for one patient's link.
type Config struct {
	Addr         string
	Patient      string
	ProbeVersion string
	ProbeKind    string        // "sdk-go"
	MaxBuffer    int           // default 1000
	FlushEvery   time.Duration // default 500ms
	MinBackoff   time.Duration // default 500ms
	MaxBackoff   time.Duration // default 30s
	MaxPending   int           // unacknowledged batches kept; default 64
	SendTimeout  time.Duration // default SendTimeout
	TLS          *tls.Config   // mutual TLS (see ClientTLS); nil means plaintext, loopback only
	Log          *slog.Logger

	// Lookup resolves a plaintext healer's host name (default: the system
	// resolver). Every address it gives must be loopback, and the link dials
	// that address, not the name.
	Lookup func(ctx context.Context, host string) ([]netip.Addr, error)

	// Remedies are announced in Hello; Treat admits and runs a signed step
	// for this link's patient (package treat). Without Treat, every
	// treatment is answered as refused.
	Remedies []*healsv1.RemedyDescriptor
	Treat    func(ctx context.Context, patient, session string, env *healsv1.SignedEnvelope) *healsv1.TreatmentResult

	// Undelivered gets the results of steps that ran but whose session ended
	// before the result was sent (the link has logged them), oldest first;
	// those a session ends with come in one call, so they can be rolled back
	// newest first. With a healer that acknowledges results (1.4) such a
	// result is kept and sent after the reconnect instead: only one given up
	// unsent comes here. Optional.
	Undelivered func(...*healsv1.TreatmentResult)
}

// Link is one patient's connection to the healer.
type Link struct {
	cfg Config

	mu sync.Mutex
	// buf holds signals encoded, and pending holds batches encoded: a signal
	// decoded can take many times its encoded size (a list of small values
	// is a tree of objects), and what waits while the healer is unreachable
	// must stay within MaxBuffer*MaxSignalBytes and MaxPending*MaxBatchBytes.
	buf []buffered
	// perPrint counts the buffered signals of each fingerprint, and perSource
	// of each kind and source (see evict).
	perPrint  map[string]int
	perSource map[string]int
	dropped   uint64
	status    string
	sessionID string
	sent      uint64

	// Delivery acknowledgements (see the package doc).
	acks      bool
	nextBatch uint64
	pending   map[uint64]kept
	resend    map[uint64]bool
	sends     map[uint64]int // how many times each pending batch was sent
	// held are the pending batches behind the oldest after a reconnect:
	// they are sent (as retries) once heldFor, the oldest, is acknowledged
	// or given up; released wakes the session's main loop for them.
	held     []uint64
	heldFor  uint64
	released chan struct{}
	// givenUp holds the batches given up under mu, logged once it is released
	// (logGivenUp): the application's log handler may report signals, and
	// Enqueue takes mu.
	givenUp []givenUp

	// slots holds one token for each treatment step running (MaxTreatments).
	slots chan struct{}
	// refusedUnsent counts busy refusals that found the result queue full
	// and were dropped instead of waiting (the healer times the step out).
	refusedUnsent atomic.Uint64
	refused       atomic.Uint64

	// welcomed is when a session got its Welcome (zero if it didn't); only
	// Run's goroutine reads or writes it. stableAfter is how long a session
	// must have lasted from then to start the backoff over: MaxBackoff (see
	// Run); a field so tests can change it.
	welcomed    time.Time
	stableAfter time.Duration
	// maxAge is MaxSessionAge, and ageGrace how long past it a session with
	// something in flight may go on (a tenth of it); fields for tests.
	maxAge, ageGrace time.Duration
	// inbound counts the healer's messages (MaxHealerMessagesPerMinute)
	// across sessions.
	inbound inbound
	// unconfirmed is the current session's results sent but not yet known
	// to have been read; only Run's goroutine uses it (heard aside).
	unconfirmed *unconfirmed

	// Treatment results kept until acknowledged (protocol 1.4, see the
	// package doc), oldest first, under mu. keepResults is whether the last
	// healer welcomed acknowledges them; it stays set while the link is down,
	// so a result made then is kept for the next session. resultsReady wakes
	// the session's main loop for a result just kept. now is the clock (a
	// field for tests).
	keepResults  bool
	unacked      []*unackedResult
	resultsReady chan struct{}
	now          func() time.Time
}

// buffered is a signal in the buffer, encoded, with its fingerprint and
// its kind and source (src).
type buffered struct {
	enc     []byte
	fp, src string
}

// bufferedOf is s as buffered, encoded as enc.
func bufferedOf(s *healsv1.Signal, enc []byte) buffered {
	return buffered{enc, s.GetFingerprint(), s.GetType() + "\x00" + s.GetSource()}
}

// inbound counts messages in fixed one-minute windows (on the monotonic
// clock). A session's reader uses it, and one ending may overlap the next.
type inbound struct {
	mu     sync.Mutex
	window time.Time
	n      int
}

// counted counts one message at now: false once there are too many.
func (in *inbound) counted(now time.Time) bool {
	in.mu.Lock()
	defer in.mu.Unlock()
	if now.Sub(in.window) >= time.Minute {
		in.window, in.n = now, 0
	}
	in.n++
	return in.n <= MaxHealerMessagesPerMinute
}

// maxUnconfirmed is how many sent results a session keeps until they are
// confirmed; past it the oldest is forgotten.
const maxUnconfirmed = 64

// unconfirmed tracks the results a session sent. The protocol has no
// acknowledgement for a result, and a send returns once the message is
// queued, not received; but the healer reads the stream in order and answers
// every heartbeat, so its k-th answer means it has read the k-th heartbeat,
// and with it every result sent before that. A result is confirmed once the
// healer has answered a heartbeat sent after it; those still unconfirmed
// when the session ends are logged as possibly undelivered (not rolled back:
// the healer may have them).
type unconfirmed struct {
	beats   uint64        // heartbeats sent
	heard   atomic.Uint64 // heartbeats answered
	results []sentResult
}

type sentResult struct {
	res  *healsv1.TreatmentResult
	beat uint64 // the heartbeat whose answer confirms it
}

// sent records a result just sent.
func (u *unconfirmed) sent(r *healsv1.TreatmentResult) {
	u.prune()
	if len(u.results) >= maxUnconfirmed {
		u.results = u.results[1:]
	}
	u.results = append(u.results, sentResult{r, u.beats + 1})
}

// settled reports whether every result sent has been confirmed.
func (u *unconfirmed) settled() bool {
	u.prune()
	return len(u.results) == 0
}

// prune forgets the results the healer has confirmed.
func (u *unconfirmed) prune() {
	heard := u.heard.Load()
	i := 0
	for i < len(u.results) && u.results[i].beat <= heard {
		i++
	}
	u.results = u.results[i:]
}

// logUnconfirmed logs, at the end of a session, the results the healer may
// not have read.
func (l *Link) logUnconfirmed(u *unconfirmed) {
	u.prune()
	for _, r := range u.results {
		l.cfg.Log.Warn("heals: treatment result may not have reached the healer: its session ended before the healer answered a later heartbeat",
			resultAttrs(l.cfg.Patient, r.res)...)
	}
}

var errRefused = errors.New("refused by healer")

// CheckPlaintext refuses a plaintext link (no TLS) to a healer that is not
// on loopback: a 127.0.0.0/8 or ::1 address, or a name whose every address
// is one of those (see PlaintextTarget).
func CheckPlaintext(addr string) error {
	_, err := PlaintextTarget(context.Background(), addr, nil)
	return err
}

// PlaintextTarget is the address to dial for a plaintext healer: a loopback
// IP as given, or the loopback address a name resolves to (every address it
// resolves to must be loopback). Anything else needs TLS.
func PlaintextTarget(ctx context.Context, addr string, lookup func(context.Context, string) ([]netip.Addr, error)) (string, error) {
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		return "", fmt.Errorf("plaintext healer %q: %w", addr, err)
	}
	if ip, err := netip.ParseAddr(host); err == nil {
		if !ip.IsLoopback() {
			return "", fmt.Errorf("plaintext is allowed only to a loopback healer, not %q: use TLS", addr)
		}
		return addr, nil
	}
	if lookup == nil {
		lookup = func(ctx context.Context, h string) ([]netip.Addr, error) {
			return net.DefaultResolver.LookupNetIP(ctx, "ip", h)
		}
	}
	ips, err := lookup(ctx, host)
	if err != nil || len(ips) == 0 {
		return "", fmt.Errorf("plaintext is allowed only to a loopback healer: %q doesn't resolve (%v): use TLS", host, err)
	}
	for _, ip := range ips {
		if !ip.Unmap().IsLoopback() {
			return "", fmt.Errorf("plaintext is allowed only to a loopback healer: %q resolves to %s: use TLS", host, ip)
		}
	}
	return net.JoinHostPort(ips[0].Unmap().String(), port), nil
}

// OwnSession reports whether a Welcome's session id belongs to the
// connection whose Hello carried nonce: it starts with the nonce's lowercase
// hex and a ".". A step signed for any other session is never admitted here.
func OwnSession(session string, nonce []byte) bool {
	return len(nonce) == 16 && strings.HasPrefix(session, hex.EncodeToString(nonce)+".")
}

// New returns a link; call Run to connect.
func New(cfg Config) *Link {
	if cfg.MaxBuffer <= 0 {
		cfg.MaxBuffer = 1000
	}
	if cfg.FlushEvery <= 0 {
		cfg.FlushEvery = 500 * time.Millisecond
	}
	if cfg.MinBackoff <= 0 {
		cfg.MinBackoff = 500 * time.Millisecond
	}
	if cfg.MaxBackoff <= 0 {
		cfg.MaxBackoff = 30 * time.Second
	}
	if cfg.MaxPending <= 0 {
		cfg.MaxPending = 64
	}
	if cfg.SendTimeout <= 0 {
		cfg.SendTimeout = SendTimeout
	}
	if cfg.Log == nil {
		cfg.Log = slog.Default()
	}
	return &Link{cfg: cfg, status: "disconnected", nextBatch: 1, perPrint: map[string]int{}, perSource: map[string]int{}, pending: map[uint64]kept{}, resend: map[uint64]bool{}, sends: map[uint64]int{}, released: make(chan struct{}, 1), slots: make(chan struct{}, MaxTreatments), stableAfter: cfg.MaxBackoff, maxAge: MaxSessionAge, ageGrace: MaxSessionAge / 10, resultsReady: make(chan struct{}, 1), now: time.Now}
}

// Enqueue buffers a signal; when the buffer is full one is dropped (see
// evict). A signal over MaxSignalBytes encoded is dropped and counted here,
// so the buffer never holds one while the healer is unreachable.
func (l *Link) Enqueue(s *healsv1.Signal) {
	enc, err := proto.Marshal(s)
	l.mu.Lock()
	defer l.mu.Unlock()
	if err != nil || len(enc) > MaxSignalBytes {
		l.dropped++
		return
	}
	b := bufferedOf(s, enc)
	l.buf = append(l.buf, b)
	l.count(b)
	l.trim()
}

// trim drops signals past MaxBuffer, counted. Callers hold mu.
func (l *Link) trim() {
	for len(l.buf) > l.cfg.MaxBuffer {
		l.evict()
		l.dropped++
	}
}

// evict drops the oldest signal of the fingerprint with the most signals
// buffered (of those tied, the one whose oldest is oldest), within the kind
// and source with the most signals buffered (likewise), so a flood of one
// signal, however it is caused, pushes out its own repeats and not the other
// incidents waiting to be sent; a flood whose subject varies (a client's
// input in it, say) pushes out signals of its own kind and source only.
// Callers hold mu.
func (l *Link) evict() {
	most := 0
	for _, n := range l.perSource {
		most = max(most, n)
	}
	src, top := "", 0
	for _, b := range l.buf {
		if l.perSource[b.src] == most && (src == "" || b.src == src) {
			src, top = b.src, max(top, l.perPrint[b.fp])
		}
	}
	for i, b := range l.buf {
		if b.src == src && l.perPrint[b.fp] == top {
			l.forget(b)
			l.buf = append(l.buf[:i], l.buf[i+1:]...)
			return
		}
	}
}

// count counts a signal put in the buffer. Callers hold mu.
func (l *Link) count(b buffered) {
	l.perPrint[b.fp]++
	l.perSource[b.src]++
}

// forget uncounts a signal taken from the buffer. Callers hold mu.
func (l *Link) forget(b buffered) {
	if l.perPrint[b.fp]--; l.perPrint[b.fp] <= 0 {
		delete(l.perPrint, b.fp)
	}
	if l.perSource[b.src]--; l.perSource[b.src] <= 0 {
		delete(l.perSource, b.src)
	}
}

// Drop counts a signal dropped before it was enqueued (its data surely
// encodes to more than MaxSignalBytes).
func (l *Link) Drop() {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.dropped++
}

// Stats reports the link's state.
type Stats struct {
	Status   string
	Session  string
	Buffered int
	Dropped  uint64
	Sent     uint64
	Pending  int // batches awaiting an ack
	Unacked  int // treatment results awaiting an ack (protocol 1.4)
}

// Stats returns a snapshot.
func (l *Link) Stats() Stats {
	l.mu.Lock()
	defer l.mu.Unlock()
	return Stats{Status: l.status, Session: l.sessionID, Buffered: len(l.buf), Dropped: l.dropped, Sent: l.sent, Pending: len(l.pending), Unacked: len(l.unacked)}
}

// Run connects and keeps reconnecting until ctx is done.
func (l *Link) Run(ctx context.Context) {
	backoff := l.cfg.MinBackoff
	for ctx.Err() == nil {
		l.welcomed = time.Time{}
		err := l.session(ctx)
		l.setStatus("disconnected", "")
		if ctx.Err() != nil {
			return
		}
		// A session that stayed up MaxBackoff after its Welcome starts the
		// backoff over, so a link that was healthy reconnects at once, however
		// many times it has reconnected before; one ended sooner backs off
		// further. So a healer that ends each session after Welcome (it can't
		// take a batch, it is overloaded, or it would reset the backoff) gets
		// a reconnect, with its handshake and resends, at most about once per
		// MaxBackoff, never more often than at the longest backoff.
		// So does one that ended at its maximum age: it was healthy.
		if errors.Is(err, errSessionAged) || !l.welcomed.IsZero() && time.Since(l.welcomed) >= l.stableAfter {
			backoff = l.cfg.MinBackoff
		}
		wait := backoff
		if errors.Is(err, errRefused) || errors.Is(err, errFlooded) {
			wait = l.cfg.MaxBackoff
		}
		l.cfg.Log.Debug("healer link down", "patient", l.cfg.Patient, "err", LogError(err), "retry_in", wait)
		select {
		case <-ctx.Done():
			return
		case <-time.After(wait + time.Duration(rand.Int64N(int64(wait)/4+1))):
		}
		backoff = min(backoff*2, l.cfg.MaxBackoff)
	}
}

func (l *Link) session(ctx context.Context) (err error) {
	l.setStatus("connecting", "")
	addr := l.cfg.Addr
	creds := insecure.NewCredentials()
	if l.cfg.TLS == nil {
		target, err := PlaintextTarget(ctx, l.cfg.Addr, l.cfg.Lookup)
		if err != nil {
			return err
		}
		addr = target
	} else {
		// Never resumed: a resumed handshake skips the certificate checks
		// (VerifyPeerCertificate, and with it the CRL), so every connection
		// makes a full one, whatever session cache the config was given.
		tc := l.cfg.TLS.Clone()
		tc.ClientSessionCache = nil
		creds = credentials.NewTLS(tc)
	}
	conn, err := grpc.NewClient(addr,
		grpc.WithTransportCredentials(creds),
		grpc.WithConnectParams(grpc.ConnectParams{Backoff: backoff.DefaultConfig, MinConnectTimeout: ConnectTimeout}),
		grpc.WithDefaultCallOptions(grpc.MaxCallRecvMsgSize(MaxRecvBytes)),
		// The healer's headers and trailers are bounded too (gRPC's default
		// is 16 MiB), as in the other heals SDKs.
		grpc.WithMaxHeaderListSize(MaxHeaderListBytes),
		// No service config from DNS (TXT records): whoever answers DNS
		// can't change the link's timeouts, limits or retries.
		grpc.WithDisableServiceConfig())
	if err != nil {
		return err
	}
	defer conn.Close()

	sctx, cancel := context.WithCancel(ctx)
	defer cancel()
	// No Welcome in time (connect, TLS and the healer's answer): the session
	// ends and the link reconnects.
	deadline := time.AfterFunc(WelcomeTimeout, cancel)
	stream, err := healsv1.NewProbeLinkClient(conn).Connect(sctx)
	if err != nil {
		return err
	}

	nonce := make([]byte, 16)
	if _, err := crand.Read(nonce); err != nil {
		return err
	}
	hello := &healsv1.Hello{Patient: l.cfg.Patient, ProbeKind: l.cfg.ProbeKind, ProbeVersion: l.cfg.ProbeVersion, ProtocolVersion: ProtocolVersion, Remedies: l.cfg.Remedies, ProbeNonce: nonce}
	if err := stream.Send(&healsv1.ProbeMessage{Body: &healsv1.ProbeMessage_Hello{Hello: hello}}); err != nil {
		return err
	}

	first, err := stream.Recv()
	if !deadline.Stop() && err == nil {
		err = fmt.Errorf("no Welcome within %s", WelcomeTimeout)
	}
	if err != nil {
		return err
	}
	if r := first.GetRefusal(); r != nil {
		l.cfg.Log.Warn("healer refused this probe", "patient", l.cfg.Patient, "reason", LogString(r.GetReason()), "detail", LogString(r.GetDetail()))
		return errRefused
	}
	w := first.GetWelcome()
	if w == nil {
		return fmt.Errorf("expected Welcome, got %T", first.GetBody())
	}
	session := w.GetSessionId()
	if !OwnSession(session, nonce) {
		return fmt.Errorf("welcome session %q is not for this connection", session)
	}
	l.setStatus("ready", session)
	l.welcomed = time.Now()
	// A tenth past its maximum age the session ends, in flight or not and
	// whatever it is doing: the stream's context is cancelled, so a send the
	// peer drags out (a resend, a long flush) ends too, not only the loop
	// below between them. The bound so holds however the peer answers.
	var overdue atomic.Bool
	hard := time.AfterFunc(l.maxAge+l.ageGrace, func() { overdue.Store(true); cancel() })
	defer hard.Stop()
	defer func() {
		if overdue.Load() {
			err = errSessionAged
		}
	}()
	l.mu.Lock()
	l.acks = acknowledges(w.GetProtocolVersion())
	l.keepResults = atLeast(w.GetProtocolVersion(), 1, 4)
	var dropped []unackedResult
	if !l.keepResults {
		for _, k := range l.unacked {
			dropped = append(dropped, *k)
		}
		l.unacked = nil
	}
	l.mu.Unlock()
	// Kept for a 1.4 healer, but this one doesn't take them again.
	l.givenUpResults(dropped)
	// From here every send is bounded: one that stalls cancels the session.
	out := bounded{stream, cancel, l.cfg.SendTimeout}
	// Results kept from earlier sessions first, then the pending batches.
	if err := l.sendUnacked(out, session); err != nil {
		return err
	}
	if err := l.resendPending(out); err != nil {
		return err
	}

	maxBatch := int(w.GetMaxBatchSize())
	if maxBatch <= 0 {
		maxBatch = 500
	}
	hb := heartbeat(w)

	conf := &unconfirmed{}
	l.unconfirmed = conf
	defer func() {
		l.unconfirmed = nil
		l.logUnconfirmed(conf)
	}()
	recvErr := make(chan error, 1)
	var heard atomic.Int64 // when the last message from the healer came
	heard.Store(time.Now().UnixNano())
	// Treatment results go out through the main loop: a gRPC stream must not
	// be written from two goroutines. Whatever is still queued when the
	// session ends was never sent. Kept results (1.4) go from the link's
	// store (sendUnacked) when resultsReady wakes it, the others through
	// results.
	results := newOutbox()
	defer func() {
		// The session is over: steps still waiting for the executor are
		// refused before the undelivered ones are rolled back. Those still
		// running are handed on with these, by the last to finish.
		cancel()
		if left := results.close(); len(left) > 0 {
			go l.undelivered(left...) // they may roll back: the link doesn't wait
		}
	}()
	go func() {
		for {
			m, err := stream.Recv()
			if err != nil {
				recvErr <- err
				return
			}
			now := time.Now()
			// An ack that answers a batch the probe sent is not counted
			// (see MaxHealerMessagesPerMinute): a flood of signals must not
			// end an honest healer's session.
			a := m.GetBatchAck()
			if !(a != nil && l.ack(a)) && !l.inbound.counted(now) {
				l.cfg.Log.Warn("heals: the healer sent too many messages; ending the session", "patient", l.cfg.Patient, "max_per_minute", MaxHealerMessagesPerMinute)
				recvErr <- errFlooded
				return
			}
			heard.Store(now.UnixNano())
			if ra := m.GetResultAck(); ra != nil {
				l.resultAck(ra)
			}
			if m.GetHeartbeat() != nil {
				conf.heard.Add(1)
			}
			if req := m.GetTreatment(); req != nil {
				l.dispatch(sctx, session, req.GetEnvelope(), results)
			}
		}
	}()

	flush := time.NewTicker(l.cfg.FlushEvery)
	defer flush.Stop()
	beat := time.NewTicker(hb)
	defer beat.Stop()
	heartbeat := func() error {
		if quiet := time.Since(time.Unix(0, heard.Load())); quiet > IdleHeartbeats*hb {
			return fmt.Errorf("nothing from the healer for %s", quiet.Round(time.Second))
		}
		msg := &healsv1.ProbeMessage{Body: &healsv1.ProbeMessage_Heartbeat{Heartbeat: &healsv1.Heartbeat{At: timestamppb.Now()}}}
		if err := out.Send(msg); err != nil {
			return err
		}
		conf.beats++
		return nil
	}
	// Between the batches of a flush or a resend: the queued results, and a
	// heartbeat when one is due, so neither waits for a long run of batches.
	between := func() error {
		if err := l.sendResults(out, results); err != nil {
			return err
		}
		if err := l.sendUnacked(out, session); err != nil {
			return err
		}
		select {
		case <-beat.C:
			return heartbeat()
		default:
			return nil
		}
	}
	age := time.NewTimer(l.maxAge - time.Duration(rand.Int64N(int64(l.maxAge)/10+1)))
	defer age.Stop()
	aged := false

	for {
		// Results first, whatever else is due.
		if err := l.sendResults(out, results); err != nil {
			return err
		}
		if err := l.sendUnacked(out, session); err != nil {
			return err
		}
		// Past its maximum age the session ends as soon as nothing of it is
		// in flight: no step running or result queued, none unconfirmed.
		if aged && results.idle() && conf.settled() {
			_ = stream.CloseSend()
			return errSessionAged
		}
		select {
		case <-age.C:
			aged = true
		case <-ctx.Done():
			_ = stream.CloseSend()
			return ctx.Err()
		case err := <-recvErr:
			return err
		case <-results.ready:
		case <-l.resultsReady:
		case <-l.released:
			if err := l.resendRetries(out, between); err != nil {
				return err
			}
		case <-beat.C:
			if err := heartbeat(); err != nil {
				return err
			}
			if err := l.resendRetries(out, between); err != nil {
				return err
			}
		case <-flush.C:
			if err := l.flush(out, maxBatch, between); err != nil {
				return err
			}
		}
	}
}

// linkStream is the probe's side of a link session.
type linkStream = grpc.BidiStreamingClient[healsv1.ProbeMessage, healsv1.HealerMessage]

var errSendTimeout = errors.New("send to healer timed out")

// bounded sends on a session's stream, each within timeout. A send that
// doesn't complete in time (the healer stopped reading, or withholds HTTP/2
// flow-control window) cancels the session, which unblocks it: the session
// ends like a lost connection, never wedged.
type bounded struct {
	linkStream
	cancel  context.CancelFunc
	timeout time.Duration
}

func (b bounded) Send(m *healsv1.ProbeMessage) error {
	t := time.AfterFunc(b.timeout, b.cancel)
	err := b.linkStream.Send(m)
	if !t.Stop() {
		return errSendTimeout
	}
	return err
}

// sendResults sends every queued treatment result. One whose send fails
// may or may not have reached the healer: it is logged, not handed on. The
// ones taken with it that were not sent go back to the outbox, ahead of any
// queued since: the session, which ends on the error, hands them all on as
// undelivered together, so each frees its slot.
func (l *Link) sendResults(stream linkStream, box *outbox) error {
	items := box.take()
	for i, it := range items {
		msg := &healsv1.ProbeMessage{Body: &healsv1.ProbeMessage_TreatmentResult{TreatmentResult: it.res}}
		err := stream.Send(msg)
		it.done()
		if err == nil && ran(it.res) && l.unconfirmed != nil {
			l.unconfirmed.sent(it.res)
		}
		if err != nil {
			if ran(it.res) {
				l.cfg.Log.Warn("heals: treatment result may not have reached the healer", resultAttrs(l.cfg.Patient, it.res)...)
			}
			box.putBack(items[i+1:])
			return err
		}
	}
	return nil
}

// flush sends what is buffered, in batches: at most the signals buffered
// when it started, so a steady flood can't keep it from returning, and
// between batches whatever between sends (the queued results, and a due
// heartbeat). While
// MaxPending batches wait for an ack it sends none (see the package doc).
func (l *Link) flush(stream linkStream, maxBatch int, between func() error) error {
	l.mu.Lock()
	left := len(l.buf)
	l.mu.Unlock()
	for {
		l.mu.Lock()
		full := l.acks && len(l.pending) >= l.cfg.MaxPending
		l.mu.Unlock()
		if full {
			return nil
		}
		batch, dropped := l.take(min(maxBatch, left))
		if len(batch) == 0 && dropped == 0 {
			return nil
		}
		sb := &healsv1.SignalBatch{Signals: batch, Dropped: dropped}
		acks := l.keep(sb)
		msg := &healsv1.ProbeMessage{Body: &healsv1.ProbeMessage_Signals{Signals: sb}}
		if err := stream.Send(msg); err != nil {
			if !acks {
				l.putBack(batch, dropped)
			}
			return err
		}
		l.mu.Lock()
		l.sent += uint64(len(batch))
		l.mu.Unlock()
		if left -= len(batch); left <= 0 {
			return nil
		}
		if err := between(); err != nil {
			return err
		}
	}
}

// batchFraming is room kept in a batch for its own fields (dropped,
// batch_id) and the ProbeMessage around it: each a tag, a length or a varint
// of at most 10 bytes.
const batchFraming = 32

// take removes the next batch from the buffer, decoded: at most n signals
// and MaxBatchBytes as sent, framing included (each signal's tag and
// length, and batchFraming). A signal over MaxSignalBytes is dropped and
// counted.
func (l *Link) take(n int) ([]*healsv1.Signal, uint64) {
	l.mu.Lock()
	defer l.mu.Unlock()
	var batch []*healsv1.Signal
	size, i := batchFraming, 0
	for ; i < len(l.buf) && len(batch) < n; i++ {
		sz := len(l.buf[i].enc)
		if sz > MaxSignalBytes {
			l.dropped++
			continue
		}
		sz += 1 + protowire.SizeVarint(uint64(sz)) // the field's tag and length
		if len(batch) > 0 && size+sz > MaxBatchBytes {
			break
		}
		s := &healsv1.Signal{}
		if proto.Unmarshal(l.buf[i].enc, s) != nil {
			l.dropped++ // encoded here, so it can't happen
			continue
		}
		batch = append(batch, s)
		size += sz
	}
	for _, b := range l.buf[:i] {
		l.forget(b)
	}
	l.buf = l.buf[i:]
	dropped := l.dropped
	l.dropped = 0
	return batch, dropped
}

// putBack returns an unsent batch to the front of the buffer.
func (l *Link) putBack(batch []*healsv1.Signal, dropped uint64) {
	back := make([]buffered, 0, len(batch))
	for _, s := range batch {
		if b, err := proto.Marshal(s); err == nil {
			back = append(back, bufferedOf(s, b))
		} else {
			dropped++
		}
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	for _, b := range back {
		l.count(b)
	}
	l.buf = append(back, l.buf...)
	l.dropped += dropped
	l.trim()
}

// dispatch runs a treatment step when a slot is free, else answers it
// REJECTED (rate_limited) at once. A step holds its slot until its result is
// sent (or handed on as undelivered), so results waiting to go out are
// bounded by MaxTreatments. A result is queued only while its session
// lives: after it ends the result is undelivered, never waits for a reader.
// Every result is labelled with session. With a healer that acknowledges
// results (1.4) it is kept instead (keepResult), and its slot freed then.
func (l *Link) dispatch(sctx context.Context, session string, env *healsv1.SignedEnvelope, results *outbox) {
	select {
	case l.slots <- struct{}{}:
	default:
		// Refused inline: no goroutine per refusal, and never a wait. When the
		// refusals queued reach maxRefusalsQueued it is dropped and counted.
		if n := l.refused.Add(1); n == 1 || n%100 == 0 {
			l.cfg.Log.Warn("treatment refused: too many in flight", "patient", l.cfg.Patient, "max", MaxTreatments, "refused", n)
		}
		r := busy(env)
		r.SessionId = session
		if !l.keepResult(r) && !results.refusal(r) {
			l.refusedUnsent.Add(1)
		}
		return
	}
	results.start()
	go func() {
		it := queued{res: l.treat(sctx, session, env), done: func() { <-l.slots }}
		var left []queued
		if it.res != nil {
			it.res.SessionId = session
		}
		if it.res != nil && l.keepResult(it.res) {
			it.done()
			left = results.end()
		} else {
			left = results.finish(it)
		}
		if len(left) > 0 {
			l.undelivered(left...)
		}
	}()
}

// undelivered handles results that never went out: each logged when its
// step ran, then handed to Config.Undelivered together; their slots are
// freed after that.
func (l *Link) undelivered(items ...queued) {
	var gone []*healsv1.TreatmentResult
	for _, it := range items {
		defer it.done()
		if ran(it.res) {
			l.cfg.Log.Warn("heals: treatment result not delivered: its session ended", resultAttrs(l.cfg.Patient, it.res)...)
			gone = append(gone, it.res)
		}
	}
	if len(gone) > 0 && l.cfg.Undelivered != nil {
		l.cfg.Undelivered(gone...)
	}
}

// ran reports whether a result is for a step that ran (not one refused).
func ran(r *healsv1.TreatmentResult) bool {
	return r.GetOutcome() != healsv1.Outcome_OUTCOME_REJECTED
}

func resultAttrs(patient string, r *healsv1.TreatmentResult) []any {
	return []any{"patient", patient, "treatment", LogString(r.GetTreatmentId()), "step", r.GetStepIndex(),
		"outcome", r.GetOutcome(), "undo_ref", LogString(r.GetUndoRef())}
}

// queued is a result waiting to be sent; done frees what it holds.
type queued struct {
	res  *healsv1.TreatmentResult
	done func()
}

// outbox holds one session's treatment results until its main loop sends
// them. Once closed (the session ended) it takes nothing more to send: what
// is left, and the results of the session's steps still running, are handed
// on together once the last of those steps is done (see leftover), so they
// can be rolled back newest first.
type outbox struct {
	ready chan struct{} // signalled when something is put

	mu      sync.Mutex
	closed  bool
	items   []queued
	refused int // busy refusals among items
	running int // steps dispatched on this session that have not finished
}

func newOutbox() *outbox { return &outbox{ready: make(chan struct{}, 1)} }

// start records a step dispatched on this session; finish ends it.
func (o *outbox) start() {
	o.mu.Lock()
	defer o.mu.Unlock()
	o.running++
}

// finish queues the result of a step started with start. Once the session
// has ended it is kept instead, and the last step to finish gets everything
// left over, for the caller to hand on as undelivered.
func (o *outbox) finish(it queued) []queued {
	o.mu.Lock()
	defer o.mu.Unlock()
	o.running--
	o.items = append(o.items, it)
	if !o.closed {
		o.signal()
	}
	return o.leftover()
}

// end ends a step started with start whose result was kept elsewhere (see
// keepResult); like finish it returns what is left over, if it was the last.
func (o *outbox) end() []queued {
	o.mu.Lock()
	defer o.mu.Unlock()
	o.running--
	return o.leftover()
}

// leftover takes what is left once the session has ended and none of its
// steps is running; nil before. Callers hold mu.
func (o *outbox) leftover() []queued {
	if !o.closed || o.running > 0 {
		return nil
	}
	items := o.items
	o.items, o.refused = nil, 0
	return items
}

// idle reports whether no step of the session is running and no result
// waits to be sent.
func (o *outbox) idle() bool {
	o.mu.Lock()
	defer o.mu.Unlock()
	return o.running == 0 && len(o.items) == 0
}

// refusal queues a busy refusal unless maxRefusalsQueued already wait.
func (o *outbox) refusal(r *healsv1.TreatmentResult) bool {
	o.mu.Lock()
	defer o.mu.Unlock()
	if o.closed || o.refused >= maxRefusalsQueued {
		return false
	}
	o.refused++
	o.items = append(o.items, queued{res: r, done: func() {}})
	o.signal()
	return true
}

func (o *outbox) signal() {
	select {
	case o.ready <- struct{}{}:
	default:
	}
}

func (o *outbox) take() []queued {
	o.mu.Lock()
	defer o.mu.Unlock()
	items := o.items
	o.items, o.refused = nil, 0
	return items
}

// putBack returns items taken but not sent to the front of the outbox, for
// close to hand on. Only the session's main loop takes from the outbox, and
// only it closes it, so it is still open.
func (o *outbox) putBack(items []queued) {
	if len(items) == 0 {
		return
	}
	o.mu.Lock()
	defer o.mu.Unlock()
	o.items = append(append([]queued(nil), items...), o.items...)
}

// close refuses anything more, and takes what is left unless a step of the
// session is still running: then the last one to finish takes it, with its
// own result (see finish).
func (o *outbox) close() []queued {
	o.mu.Lock()
	defer o.mu.Unlock()
	o.closed = true
	return o.leftover()
}

// busy answers a step refused because MaxTreatments are running. The ids
// come from the unverified payload, as for any rejection: they only label
// the answer, and only they are read (Label).
func busy(env *healsv1.SignedEnvelope) *healsv1.TreatmentResult {
	id, index := Label(env.GetPayload())
	return &healsv1.TreatmentResult{
		TreatmentId: id, StepIndex: index,
		Outcome: healsv1.Outcome_OUTCOME_REJECTED, RejectReason: healsv1.RejectReason_REJECT_REASON_RATE_LIMITED,
	}
}

// running reports the treatment steps in flight.
func (l *Link) running() int { return len(l.slots) }

func (l *Link) treat(ctx context.Context, session string, env *healsv1.SignedEnvelope) *healsv1.TreatmentResult {
	if l.cfg.Treat != nil {
		return l.cfg.Treat(ctx, l.cfg.Patient, session, env)
	}
	return &healsv1.TreatmentResult{Outcome: healsv1.Outcome_OUTCOME_REJECTED, RejectReason: healsv1.RejectReason_REJECT_REASON_UNKNOWN_REMEDY}
}

// acknowledges: a healer that announces a compatible version in Welcome
// acknowledges batches (1.2+; 1.1 healers leave it empty).
func acknowledges(version string) bool {
	major, _, _ := strings.Cut(ProtocolVersion, ".")
	return version != "" && strings.HasPrefix(version, major+".")
}

// atLeast reports whether a Welcome's protocol version is major.minor or
// later, compared as numbers (a patch number, if any, doesn't count); an
// empty or malformed one is not (a 1.1 healer leaves it empty).
func atLeast(version string, major, minor int) bool {
	a, b, ok := strings.Cut(version, ".")
	if !ok {
		return false
	}
	b, _, _ = strings.Cut(b, ".")
	ma, err1 := strconv.Atoi(a)
	mi, err2 := strconv.Atoi(b)
	if err1 != nil || err2 != nil {
		return false
	}
	return ma > major || ma == major && mi >= minor
}

// unackedResult is a treatment result kept until the healer acknowledges
// it: when it was kept, and the session it was last sent on ("" if never).
type unackedResult struct {
	res    *healsv1.TreatmentResult
	at     time.Time
	sentOn string
}

// keepResult keeps a result until its ResultAck, when the last healer
// welcomed acknowledges results, and wakes the session's main loop to send
// it; false (nothing kept) otherwise. Past MaxUnackedResults one is given
// up: the oldest refusal, else the oldest result, so refusals (a step past
// MaxTreatments is refused unchecked) can't push out a step that ran.
func (l *Link) keepResult(r *healsv1.TreatmentResult) bool {
	l.mu.Lock()
	if !l.keepResults {
		l.mu.Unlock()
		return false
	}
	now := l.now()
	gone := l.expireResults(now)
	l.unacked = append(l.unacked, &unackedResult{res: r, at: now})
	for len(l.unacked) > MaxUnackedResults {
		i := 0
		for j, k := range l.unacked {
			if !ran(k.res) {
				i = j
				break
			}
		}
		gone = append(gone, *l.unacked[i])
		l.unacked = append(l.unacked[:i:i], l.unacked[i+1:]...)
	}
	l.mu.Unlock()
	l.givenUpResults(gone)
	select {
	case l.resultsReady <- struct{}{}:
	default:
	}
	return true
}

// expireResults takes the kept results older than MaxUnackedResultAge, for
// givenUpResults: copies, read under mu (sendUnacked sets sentOn). Callers
// hold mu.
func (l *Link) expireResults(now time.Time) []unackedResult {
	var gone []unackedResult
	for len(l.unacked) > 0 && now.Sub(l.unacked[0].at) > MaxUnackedResultAge {
		gone = append(gone, *l.unacked[0])
		l.unacked[0] = nil
		l.unacked = l.unacked[1:]
	}
	return gone
}

// givenUpResults logs the kept results given up, and hands those of steps
// that ran and were never sent to Config.Undelivered, as for a session's
// end. Callers must not hold mu: the log handler is the application's, and
// Undelivered may roll back (it runs on its own goroutine, so a refusal
// kept in the reading goroutine never waits for it).
func (l *Link) givenUpResults(gone []unackedResult) {
	var unsent []*healsv1.TreatmentResult
	for _, k := range gone {
		if !ran(k.res) {
			continue
		}
		if k.sentOn == "" {
			l.cfg.Log.Warn("heals: treatment result not delivered: given up before it could be sent", resultAttrs(l.cfg.Patient, k.res)...)
			unsent = append(unsent, k.res)
		} else {
			l.cfg.Log.Warn("heals: treatment result may not have reached the healer: given up without an ack", resultAttrs(l.cfg.Patient, k.res)...)
		}
	}
	if len(unsent) > 0 && l.cfg.Undelivered != nil {
		go l.cfg.Undelivered(unsent...)
	}
}

// resultAck forgets the oldest kept result for the ack's treatment and step.
func (l *Link) resultAck(a *healsv1.ResultAck) {
	l.mu.Lock()
	defer l.mu.Unlock()
	for i, k := range l.unacked {
		if k.res.GetTreatmentId() == a.GetTreatmentId() && k.res.GetStepIndex() == a.GetStepIndex() {
			l.unacked = append(l.unacked[:i:i], l.unacked[i+1:]...)
			return
		}
	}
}

// sendUnacked sends, oldest first, every kept result not yet sent on this
// session: after Welcome those kept from earlier sessions, later each result
// just kept. A result goes unchanged, still naming the session its step
// arrived on. One whose send fails stays kept for the next session.
func (l *Link) sendUnacked(stream linkStream, session string) error {
	l.mu.Lock()
	gone := l.expireResults(l.now())
	var due []*unackedResult
	for _, k := range l.unacked {
		if k.sentOn != session {
			due = append(due, k)
		}
	}
	l.mu.Unlock()
	l.givenUpResults(gone)
	for _, k := range due {
		msg := &healsv1.ProbeMessage{Body: &healsv1.ProbeMessage_TreatmentResult{TreatmentResult: k.res}}
		if err := stream.Send(msg); err != nil {
			return err
		}
		l.mu.Lock()
		k.sentOn = session
		l.mu.Unlock()
	}
	return nil
}

// keep gives the batch an id and holds it until acknowledged, when the
// healer acknowledges. Past MaxPending the oldest is given up; its signals
// are reported as dropped in a later batch.
func (l *Link) keep(b *healsv1.SignalBatch) bool {
	defer l.logGivenUp() // after mu is released
	l.mu.Lock()
	defer l.mu.Unlock()
	// A batch that only reports dropped signals is sent once, without an id,
	// and not kept: keeping it would push out the next oldest batch, whose
	// drop would make another such batch, and so on without end.
	if !l.acks || len(b.GetSignals()) == 0 {
		return false
	}
	b.BatchId = l.nextBatch
	l.nextBatch++
	enc, err := proto.Marshal(b)
	if err != nil {
		// Its signals were encoded already, so it can't happen: sent once.
		b.BatchId = 0
		return false
	}
	l.pending[b.BatchId] = kept{enc: enc, signals: len(b.GetSignals()), dropped: b.GetDropped(), asked: true}
	l.sends[b.BatchId] = 1
	if len(l.pending) > l.cfg.MaxPending {
		l.giveUp(l.pendingIDs()[0])
	}
	return true
}

// kept is a pending batch, encoded with its id. asked is set by each send
// and cleared by the first ack after it: that ack answers the send, and is
// not counted against MaxHealerMessagesPerMinute.
type kept struct {
	enc     []byte
	signals int
	dropped uint64
	asked   bool
}

// batch decodes a pending batch.
func (k kept) batch() *healsv1.SignalBatch {
	b := &healsv1.SignalBatch{}
	_ = proto.Unmarshal(k.enc, b) // it was encoded here
	return b
}

type givenUp struct {
	batch   uint64
	signals int
	sends   int
}

// giveUp drops a pending batch and counts its signals as dropped. Callers
// hold mu, and call logGivenUp after releasing it.
func (l *Link) giveUp(id uint64) {
	gone := l.pending[id]
	delete(l.pending, id)
	delete(l.resend, id)
	sends := l.sends[id]
	delete(l.sends, id)
	l.dropped += uint64(gone.signals) + gone.dropped
	l.givenUp = append(l.givenUp, givenUp{id, gone.signals, sends})
	if id == l.heldFor {
		l.release()
	}
}

// release queues the batches held behind heldFor to be sent, and wakes the
// session's main loop for them. Callers hold mu.
func (l *Link) release() {
	for _, id := range l.held {
		if _, ok := l.pending[id]; ok {
			l.resend[id] = true
		}
	}
	l.held, l.heldFor = nil, 0
	select {
	case l.released <- struct{}{}:
	default:
	}
}

// logGivenUp logs the batches given up. Callers must not hold mu: the log
// handler is the application's, and may report a signal.
func (l *Link) logGivenUp() {
	l.mu.Lock()
	gone := l.givenUp
	l.givenUp = nil
	l.mu.Unlock()
	for _, g := range gone {
		l.cfg.Log.Warn("no ack for batch; signals dropped", "patient", l.cfg.Patient, "batch", g.batch, "signals", g.signals, "sends", g.sends)
	}
}

// again counts one more send of a pending batch; false (and the batch given
// up) when it has had MaxBatchSends already. Callers hold mu.
func (l *Link) again(id uint64) bool {
	if l.sends[id] >= MaxBatchSends {
		l.giveUp(id)
		return false
	}
	l.sends[id]++
	k := l.pending[id]
	k.asked = true
	l.pending[id] = k
	return true
}

// ack takes a BatchAck. It reports whether the ack answers a send of a
// pending batch, the first ack since that send: the probe's sends bound how
// many such acks come, so they are not counted as the healer's messages.
func (l *Link) ack(a *healsv1.BatchAck) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	k, ok := l.pending[a.GetBatchId()]
	if !ok {
		return false
	}
	if a.GetRetry() {
		l.resend[a.GetBatchId()] = true
		answered := k.asked
		k.asked = false
		l.pending[a.GetBatchId()] = k
		return answered
	}
	delete(l.pending, a.GetBatchId())
	delete(l.resend, a.GetBatchId())
	delete(l.sends, a.GetBatchId())
	if a.GetBatchId() == l.heldFor {
		l.release()
	}
	return k.asked
}

// pendingIDs, oldest first. Callers hold mu.
func (l *Link) pendingIDs() []uint64 {
	ids := make([]uint64, 0, len(l.pending))
	for id := range l.pending {
		ids = append(ids, id)
	}
	sort.Slice(ids, func(i, j int) bool { return ids[i] < ids[j] })
	return ids
}

// resendPending sends pending batches again after Welcome. A healer that
// no longer acknowledges gets them all once, without ids. One that does gets
// only the oldest now (one more send, or given up past MaxBatchSends, and
// then the next is the oldest): the healer takes batches in order, so when
// one ends the stream it is the oldest unacknowledged. The batches behind it
// are held, and sent once it is acknowledged (see release), each send
// counted: none is sent, or uses up a send, on a session that ends at the
// oldest.
func (l *Link) resendPending(stream linkStream) error {
	l.mu.Lock()
	defer l.logGivenUp()
	var batches []kept
	l.resend = map[uint64]bool{}
	l.held, l.heldFor = nil, 0
	ids := l.pendingIDs()
	noIDs := !l.acks
	if noIDs {
		for _, id := range ids {
			batches = append(batches, l.pending[id])
		}
		l.pending, l.sends = map[uint64]kept{}, map[uint64]int{}
	} else {
		for i, id := range ids {
			if l.again(id) {
				batches = append(batches, l.pending[id])
				l.held, l.heldFor = ids[i+1:], id
				break
			}
		}
	}
	// A wake-up left from an earlier session is spent: nothing is released.
	select {
	case <-l.released:
	default:
	}
	l.mu.Unlock()
	// Nothing to send between them yet: no step of this session has run.
	return send(stream, batches, noIDs, func() error { return nil })
}

// resendRetries sends the batches due again (a retry ack's, or those
// released behind the oldest after a reconnect), and between them whatever
// between sends, as flush does: up to MaxPending batches can be due at once.
func (l *Link) resendRetries(stream linkStream, between func() error) error {
	l.mu.Lock()
	defer l.logGivenUp()
	var due []uint64
	for _, id := range l.pendingIDs() {
		if l.resend[id] {
			due = append(due, id)
		}
	}
	// Cleared first: a batch given up below may release those held behind
	// it into resend, for the next round.
	l.resend = map[uint64]bool{}
	var batches []kept
	for _, id := range due {
		if l.again(id) {
			batches = append(batches, l.pending[id])
		}
	}
	l.mu.Unlock()
	return send(stream, batches, false, between)
}

// send sends pending batches, each decoded only as it goes out; with noIDs
// without their ids. Between two batches it calls between.
func send(stream linkStream, batches []kept, noIDs bool, between func() error) error {
	for i, k := range batches {
		if i > 0 {
			if err := between(); err != nil {
				return err
			}
		}
		b := k.batch()
		if noIDs {
			b.BatchId = 0
		}
		if err := stream.Send(&healsv1.ProbeMessage{Body: &healsv1.ProbeMessage_Signals{Signals: b}}); err != nil {
			return err
		}
	}
	return nil
}

func (l *Link) setStatus(status, session string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.status, l.sessionID = status, session
}

// MaxLogString is how many bytes of a peer's string LogString keeps.
const MaxLogString = 200

// LogString makes a string from the healer (or any peer) safe for a log
// line: cut to MaxLogString bytes on a rune boundary, marked "..." when cut,
// and quoted with strconv.Quote, so CR, LF and other control bytes can't
// forge a line and the length is bounded.
func LogString(s string) string {
	if len(s) > MaxLogString {
		n := MaxLogString
		for n > 0 && !utf8.RuneStart(s[n]) {
			n--
		}
		s = s[:n] + "..."
	}
	return strconv.Quote(s)
}

// LogError is LogString of an error's text; nil stays nil.
func LogError(err error) any {
	if err == nil {
		return nil
	}
	return LogString(err.Error())
}
