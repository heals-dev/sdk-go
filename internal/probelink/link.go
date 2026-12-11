// Package probelink streams one patient's signals to the healer over the heals
// probe protocol (docs/14-protocol.md): dial out, Hello, wait for Welcome,
// then batches and heartbeats. A bounded buffer holds signals while the healer
// is unreachable; when it is full the oldest are dropped and counted, and the
// count goes out with the next batch.
//
// Delivery: when the healer acknowledges batches (protocol 1.2, announced in
// Welcome), each batch carries a batch_id and stays pending until its
// BatchAck. After a reconnect pending batches are sent again, oldest first;
// an ack with retry sends the batch again at the next heartbeat. The healer
// ignores signals it already has. Pending batches are bounded (MaxPending):
// past it the oldest is given up and reported as dropped. They live in
// memory, so a restart of the operator loses them.
//
// With Config.TLS the link uses mutual TLS with the probe-link profile (TLS
// 1.3, hybrid post-quantum key exchange); its certificate names the probe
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
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/timestamppb"
)

// ProtocolVersion is the probe protocol version this link speaks.
const ProtocolVersion = "1.3"

// Bounds of one connection: connecting (TCP and TLS) and waiting for the
// Welcome each have a deadline; one send to the healer must complete within
// SendTimeout (a healer that stops reading, or withholds flow-control window,
// ends the session like a lost connection, and the link reconnects with
// backoff); a signal over MaxSignalBytes once encoded is dropped and counted
// when it is enqueued; a batch carries at most MaxBatchBytes; a message from
// the healer may be at most MaxRecvBytes.
const (
	ConnectTimeout = 10 * time.Second
	WelcomeTimeout = 10 * time.Second
	SendTimeout    = 10 * time.Second
	MaxSignalBytes = 64 << 10
	MaxBatchBytes  = 1 << 20
	MaxRecvBytes   = 4 << 20
)

// MaxTreatments is how many treatment steps may be in flight (the executor
// runs them one at a time). A request past
// it is answered REJECTED (rate_limited) without starting any work, so a
// healer can't make the service start unbounded work.
const MaxTreatments = 4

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
}

// Link is one patient's connection to the healer.
type Link struct {
	cfg Config

	mu        sync.Mutex
	buf       []*healsv1.Signal
	dropped   uint64
	status    string
	sessionID string
	sent      uint64

	// Delivery acknowledgements (see the package doc).
	acks      bool
	nextBatch uint64
	pending   map[uint64]*healsv1.SignalBatch
	resend    map[uint64]bool

	// slots holds one token for each treatment step running (MaxTreatments).
	slots chan struct{}
	// refusedUnsent counts busy refusals that found the result queue full
	// and were dropped instead of waiting (the healer times the step out).
	refusedUnsent atomic.Uint64
	refused       atomic.Uint64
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
	return &Link{cfg: cfg, status: "disconnected", nextBatch: 1, pending: map[uint64]*healsv1.SignalBatch{}, resend: map[uint64]bool{}, slots: make(chan struct{}, MaxTreatments)}
}

// Enqueue buffers a signal, dropping the oldest when the buffer is full. A
// signal over MaxSignalBytes encoded is dropped and counted here, so the
// buffer never holds one while the healer is unreachable.
func (l *Link) Enqueue(s *healsv1.Signal) {
	big := proto.Size(s) > MaxSignalBytes
	l.mu.Lock()
	defer l.mu.Unlock()
	if big {
		l.dropped++
		return
	}
	l.buf = append(l.buf, s)
	if over := len(l.buf) - l.cfg.MaxBuffer; over > 0 {
		l.buf = l.buf[over:]
		l.dropped += uint64(over)
	}
}

// Stats reports the link's state.
type Stats struct {
	Status   string
	Session  string
	Buffered int
	Dropped  uint64
	Sent     uint64
	Pending  int // batches awaiting an ack
}

// Stats returns a snapshot.
func (l *Link) Stats() Stats {
	l.mu.Lock()
	defer l.mu.Unlock()
	return Stats{Status: l.status, Session: l.sessionID, Buffered: len(l.buf), Dropped: l.dropped, Sent: l.sent, Pending: len(l.pending)}
}

// Run connects and keeps reconnecting until ctx is done.
func (l *Link) Run(ctx context.Context) {
	backoff := l.cfg.MinBackoff
	for ctx.Err() == nil {
		err := l.session(ctx)
		l.setStatus("disconnected", "")
		if ctx.Err() != nil {
			return
		}
		wait := backoff
		if errors.Is(err, errRefused) {
			wait = l.cfg.MaxBackoff
		} else if err == nil {
			backoff = l.cfg.MinBackoff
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

func (l *Link) session(ctx context.Context) error {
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
		creds = credentials.NewTLS(l.cfg.TLS)
	}
	conn, err := grpc.NewClient(addr,
		grpc.WithTransportCredentials(creds),
		grpc.WithConnectParams(grpc.ConnectParams{Backoff: backoff.DefaultConfig, MinConnectTimeout: ConnectTimeout}),
		grpc.WithDefaultCallOptions(grpc.MaxCallRecvMsgSize(MaxRecvBytes)))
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
	l.mu.Lock()
	l.acks = acknowledges(w.GetProtocolVersion())
	l.mu.Unlock()
	// From here every send is bounded: one that stalls cancels the session.
	out := bounded{stream, cancel, l.cfg.SendTimeout}
	if err := l.resendPending(out); err != nil {
		return err
	}

	maxBatch := int(w.GetMaxBatchSize())
	if maxBatch <= 0 {
		maxBatch = 500
	}
	hb := time.Duration(max(w.GetHeartbeatSeconds(), 1)) * time.Second

	recvErr := make(chan error, 1)
	// Treatment results go out through the main loop: a gRPC stream must not
	// be written from two goroutines.
	results := make(chan *healsv1.TreatmentResult, 8)
	go func() {
		for {
			m, err := stream.Recv()
			if err != nil {
				recvErr <- err
				return
			}
			if a := m.GetBatchAck(); a != nil {
				l.ack(a)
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

	for {
		select {
		case <-ctx.Done():
			_ = stream.CloseSend()
			return ctx.Err()
		case err := <-recvErr:
			return err
		case res := <-results:
			msg := &healsv1.ProbeMessage{Body: &healsv1.ProbeMessage_TreatmentResult{TreatmentResult: res}}
			if err := out.Send(msg); err != nil {
				return err
			}
		case <-beat.C:
			msg := &healsv1.ProbeMessage{Body: &healsv1.ProbeMessage_Heartbeat{Heartbeat: &healsv1.Heartbeat{At: timestamppb.Now()}}}
			if err := out.Send(msg); err != nil {
				return err
			}
			if err := l.resendRetries(out); err != nil {
				return err
			}
		case <-flush.C:
			if err := l.flush(out, maxBatch); err != nil {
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

func (l *Link) flush(stream linkStream, maxBatch int) error {
	for {
		batch, dropped := l.take(maxBatch)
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
	}
}

// take removes the next batch from the buffer: at most n signals and
// MaxBatchBytes encoded. A signal over MaxSignalBytes is dropped and counted.
func (l *Link) take(n int) ([]*healsv1.Signal, uint64) {
	l.mu.Lock()
	defer l.mu.Unlock()
	var batch []*healsv1.Signal
	size, i := 0, 0
	for ; i < len(l.buf) && len(batch) < n; i++ {
		sz := proto.Size(l.buf[i])
		if sz > MaxSignalBytes {
			l.dropped++
			continue
		}
		if len(batch) > 0 && size+sz > MaxBatchBytes {
			break
		}
		batch = append(batch, l.buf[i])
		size += sz
	}
	l.buf = l.buf[i:]
	dropped := l.dropped
	l.dropped = 0
	return batch, dropped
}

// putBack returns an unsent batch to the front of the buffer.
func (l *Link) putBack(batch []*healsv1.Signal, dropped uint64) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.buf = append(batch, l.buf...)
	l.dropped += dropped
	if over := len(l.buf) - l.cfg.MaxBuffer; over > 0 {
		l.buf = l.buf[over:]
		l.dropped += uint64(over)
	}
}

// dispatch runs a treatment step when a slot is free, else answers it
// REJECTED (rate_limited) at once. Results are handed over only while the
// session lives: after it ends nothing waits on a reader that is gone.
func (l *Link) dispatch(sctx context.Context, session string, env *healsv1.SignedEnvelope, results chan<- *healsv1.TreatmentResult) {
	deliver := func(r *healsv1.TreatmentResult) {
		select {
		case results <- r:
		case <-sctx.Done():
		}
	}
	select {
	case l.slots <- struct{}{}:
	default:
		// Refused inline: no goroutine per refusal, and never a wait. When the
		// result queue is full the refusal is dropped and counted.
		if n := l.refused.Add(1); n == 1 || n%100 == 0 {
			l.cfg.Log.Warn("treatment refused: too many in flight", "patient", l.cfg.Patient, "max", MaxTreatments, "refused", n)
		}
		select {
		case results <- busy(env):
		default:
			l.refusedUnsent.Add(1)
		}
		return
	}
	go func() {
		defer func() { <-l.slots }()
		deliver(l.treat(sctx, session, env))
	}()
}

// busy answers a step refused because MaxTreatments are running. The ids
// come from the unverified payload, as for any rejection: they only label
// the answer.
func busy(env *healsv1.SignedEnvelope) *healsv1.TreatmentResult {
	step := &healsv1.TreatmentStep{}
	_ = proto.Unmarshal(env.GetPayload(), step)
	return &healsv1.TreatmentResult{
		TreatmentId: step.GetTreatmentId(), StepIndex: step.GetStepIndex(),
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

// keep gives the batch an id and holds it until acknowledged, when the
// healer acknowledges. Past MaxPending the oldest is given up; its signals
// are reported as dropped in a later batch.
func (l *Link) keep(b *healsv1.SignalBatch) bool {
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
	l.pending[b.BatchId] = b
	if len(l.pending) > l.cfg.MaxPending {
		oldest := l.pendingIDs()[0]
		gone := l.pending[oldest]
		delete(l.pending, oldest)
		delete(l.resend, oldest)
		l.dropped += uint64(len(gone.GetSignals())) + gone.GetDropped()
		l.cfg.Log.Warn("no ack for batch; signals dropped", "patient", l.cfg.Patient, "batch", oldest, "signals", len(gone.GetSignals()))
	}
	return true
}

func (l *Link) ack(a *healsv1.BatchAck) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if _, ok := l.pending[a.GetBatchId()]; !ok {
		return
	}
	if a.GetRetry() {
		l.resend[a.GetBatchId()] = true
		return
	}
	delete(l.pending, a.GetBatchId())
	delete(l.resend, a.GetBatchId())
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

// resendPending sends every pending batch again after Welcome. A healer that
// no longer acknowledges gets them once, without ids.
func (l *Link) resendPending(stream linkStream) error {
	l.mu.Lock()
	var batches []*healsv1.SignalBatch
	for _, id := range l.pendingIDs() {
		b := l.pending[id]
		if !l.acks {
			b = &healsv1.SignalBatch{Signals: b.GetSignals(), Dropped: b.GetDropped()}
		}
		batches = append(batches, b)
	}
	if !l.acks {
		l.pending = map[uint64]*healsv1.SignalBatch{}
	}
	l.resend = map[uint64]bool{}
	l.mu.Unlock()
	return send(stream, batches)
}

func (l *Link) resendRetries(stream linkStream) error {
	l.mu.Lock()
	var batches []*healsv1.SignalBatch
	for _, id := range l.pendingIDs() {
		if l.resend[id] {
			batches = append(batches, l.pending[id])
		}
	}
	l.resend = map[uint64]bool{}
	l.mu.Unlock()
	return send(stream, batches)
}

func send(stream linkStream, batches []*healsv1.SignalBatch) error {
	for _, b := range batches {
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
