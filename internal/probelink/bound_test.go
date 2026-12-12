package probelink

import (
	"context"
	"fmt"
	"log/slog"
	"net"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	healsv1 "github.com/heals-dev/sdk-go/internal/healsv1"
	"google.golang.org/grpc"
	"google.golang.org/protobuf/proto"
)

// floodHealer welcomes the probe, sends n treatment requests at once, and
// hands back every result. With hangUp it ends the session right after.
type floodHealer struct {
	healsv1.UnimplementedProbeLinkServer
	n       int
	hangUp  bool
	deaf    bool // never reads the probe's results back
	results chan *healsv1.TreatmentResult
	once    sync.Once
}

func (h *floodHealer) Connect(stream grpc.BidiStreamingServer[healsv1.ProbeMessage, healsv1.HealerMessage]) error {
	msg, err := stream.Recv()
	if err != nil {
		return nil
	}
	w := &healsv1.Welcome{SessionId: sessionFor(msg.GetHello(), "s-flood"), MaxBatchSize: 10, HeartbeatSeconds: 60, ProtocolVersion: "1.2"}
	_ = stream.Send(&healsv1.HealerMessage{Body: &healsv1.HealerMessage_Welcome{Welcome: w}})
	first := false
	h.once.Do(func() { first = true })
	if first {
		for i := range h.n {
			payload, _ := proto.Marshal(&healsv1.TreatmentStep{TreatmentId: fmt.Sprintf("t%d", i)})
			req := &healsv1.TreatmentRequest{Envelope: &healsv1.SignedEnvelope{Payload: payload}}
			_ = stream.Send(&healsv1.HealerMessage{Body: &healsv1.HealerMessage_Treatment{Treatment: req}})
		}
	}
	if h.hangUp {
		return nil
	}
	if h.deaf {
		<-stream.Context().Done()
		return nil
	}
	for {
		m, err := stream.Recv()
		if err != nil {
			return nil
		}
		if r := m.GetTreatmentResult(); r != nil {
			h.results <- r
		}
	}
}

func startFlood(t *testing.T, h healsv1.ProbeLinkServer) string {
	t.Helper()
	lis, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	srv := grpc.NewServer()
	healsv1.RegisterProbeLinkServer(srv, h)
	go func() { _ = srv.Serve(lis) }()
	t.Cleanup(srv.Stop)
	return lis.Addr().String()
}

// blocking returns a Treat that holds every step until release is closed,
// and records how many ran at once.
func blocking(release <-chan struct{}, now, peak *atomic.Int32) func(context.Context, string, string, *healsv1.SignedEnvelope) *healsv1.TreatmentResult {
	return func(_ context.Context, _, _ string, env *healsv1.SignedEnvelope) *healsv1.TreatmentResult {
		n := now.Add(1)
		for {
			p := peak.Load()
			if n <= p || peak.CompareAndSwap(p, n) {
				break
			}
		}
		<-release
		now.Add(-1)
		step := &healsv1.TreatmentStep{}
		_ = proto.Unmarshal(env.GetPayload(), step)
		return &healsv1.TreatmentResult{TreatmentId: step.GetTreatmentId(), Outcome: healsv1.Outcome_OUTCOME_APPLIED}
	}
}

func TestTreatmentsPastTheBoundAreRefusedWithoutRunning(t *testing.T) {
	h := &floodHealer{n: 10, results: make(chan *healsv1.TreatmentResult, 20)}
	addr := startFlood(t, h)
	release := make(chan struct{})
	var now, peak atomic.Int32
	cfg := testConfig(addr)
	cfg.Treat = blocking(release, &now, &peak)
	runLink(t, cfg)

	refused := map[string]bool{}
	for len(refused) < 10-MaxTreatments {
		select {
		case r := <-h.results:
			if r.GetOutcome() != healsv1.Outcome_OUTCOME_REJECTED || r.GetRejectReason() != healsv1.RejectReason_REJECT_REASON_RATE_LIMITED {
				t.Fatalf("before release, got %v", r)
			}
			if !strings.HasPrefix(r.GetTreatmentId(), "t") {
				t.Fatalf("refusal without the step's id: %v", r)
			}
			refused[r.GetTreatmentId()] = true
		case <-time.After(5 * time.Second):
			t.Fatalf("only %d refusals", len(refused))
		}
	}
	close(release)
	for applied := 0; applied < MaxTreatments; {
		select {
		case r := <-h.results:
			if r.GetOutcome() != healsv1.Outcome_OUTCOME_APPLIED || refused[r.GetTreatmentId()] {
				t.Fatalf("after release, got %v", r)
			}
			applied++
		case <-time.After(5 * time.Second):
			t.Fatalf("only %d applied", applied)
		}
	}
	if p := peak.Load(); p > MaxTreatments {
		t.Fatalf("%d steps ran at once, want at most %d", p, MaxTreatments)
	}
}

func TestStepsThatOutliveTheSessionDoNotBlock(t *testing.T) {
	h := &floodHealer{n: MaxTreatments, hangUp: true, results: make(chan *healsv1.TreatmentResult, 20)}
	addr := startFlood(t, h)
	release := make(chan struct{})
	var now, peak atomic.Int32
	cfg := testConfig(addr)
	cfg.Treat = blocking(release, &now, &peak)
	l := runLink(t, cfg)

	deadline := time.Now().Add(5 * time.Second)
	for l.running() < MaxTreatments {
		if time.Now().After(deadline) {
			t.Fatalf("only %d steps started", l.running())
		}
		time.Sleep(10 * time.Millisecond)
	}
	// The healer hung up; let the link see it, then finish the steps.
	time.Sleep(200 * time.Millisecond)
	close(release)
	deadline = time.Now().Add(5 * time.Second)
	for l.running() > 0 {
		if time.Now().After(deadline) {
			t.Fatalf("%d steps still hold a slot: their results block", l.running())
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func TestPlaintextOnlyToLoopback(t *testing.T) {
	for _, ok := range []string{"127.0.0.1:7443", "127.9.9.9:1", "[::1]:7443", "localhost:7443"} {
		if err := CheckPlaintext(ok); err != nil {
			t.Errorf("%s: %v", ok, err)
		}
	}
	for _, bad := range []string{"healer.internal:7443", "10.0.0.5:7443", "[2001:db8::1]:7443", "0.0.0.0:7443", "localhost.evil.example:1"} {
		if err := CheckPlaintext(bad); err == nil {
			t.Errorf("%s: plaintext allowed", bad)
		}
	}
	l := New(testConfig("192.0.2.1:7443"))
	if err := l.session(context.Background()); err == nil || !strings.Contains(err.Error(), "loopback") {
		t.Fatalf("session to a remote healer in plaintext: %v", err)
	}
}

// A healer that floods requests and never reads the answers gets refusals
// without a goroutine each: the goroutine count stays bounded.
func TestAFloodOfRefusalsStartsNoGoroutines(t *testing.T) {
	const n = MaxHealerMessagesPerMinute
	h := &floodHealer{n: n, deaf: true, results: make(chan *healsv1.TreatmentResult, 1)}
	addr := startFlood(t, h)
	release := make(chan struct{})
	defer close(release)
	var now, peak atomic.Int32
	cfg := testConfig(addr)
	cfg.Treat = blocking(release, &now, &peak)
	base := runtime.NumGoroutine()
	l := runLink(t, cfg)

	deadline := time.Now().Add(10 * time.Second)
	for l.refused.Load() < n-MaxTreatments {
		if time.Now().After(deadline) {
			t.Fatalf("only %d refused", l.refused.Load())
		}
		time.Sleep(10 * time.Millisecond)
	}
	if g := runtime.NumGoroutine(); g > base+MaxTreatments+40 {
		t.Fatalf("%d goroutines after %d refusals (base %d)", g, n-MaxTreatments, base)
	}
	if l.running() != MaxTreatments {
		t.Fatalf("running %d", l.running())
	}
}

// chattyHealer welcomes the probe and then sends n heartbeats at once; it
// records when each session started and ended.
type chattyHealer struct {
	healsv1.UnimplementedProbeLinkServer
	n      int
	mu     sync.Mutex
	starts []time.Time
	ends   []time.Time
}

func (h *chattyHealer) Connect(stream grpc.BidiStreamingServer[healsv1.ProbeMessage, healsv1.HealerMessage]) error {
	msg, err := stream.Recv()
	if err != nil {
		return nil
	}
	h.mu.Lock()
	h.starts = append(h.starts, time.Now())
	h.mu.Unlock()
	defer func() {
		h.mu.Lock()
		h.ends = append(h.ends, time.Now())
		h.mu.Unlock()
	}()
	w := &healsv1.Welcome{SessionId: sessionFor(msg.GetHello(), "s-chatty"), MaxBatchSize: 10, HeartbeatSeconds: 60, ProtocolVersion: "1.2"}
	_ = stream.Send(&healsv1.HealerMessage{Body: &healsv1.HealerMessage_Welcome{Welcome: w}})
	for range h.n {
		if stream.Send(&healsv1.HealerMessage{Body: &healsv1.HealerMessage_Heartbeat{Heartbeat: &healsv1.Heartbeat{}}}) != nil {
			return nil
		}
	}
	for {
		if _, err := stream.Recv(); err != nil {
			return nil
		}
	}
}

func (h *chattyHealer) sessions() (starts, ends []time.Time) {
	h.mu.Lock()
	defer h.mu.Unlock()
	return append([]time.Time(nil), h.starts...), append([]time.Time(nil), h.ends...)
}

// A healer that sends more than MaxHealerMessagesPerMinute in a minute has
// its session ended, and the probe waits the maximum backoff to reconnect.
func TestAFloodOfHealerMessagesEndsTheSession(t *testing.T) {
	h := &chattyHealer{n: MaxHealerMessagesPerMinute + 1}
	addr := startFlood(t, h)
	cfg := testConfig(addr)
	cfg.MinBackoff, cfg.MaxBackoff = 10*time.Millisecond, time.Second
	runLink(t, cfg)

	deadline := time.Now().Add(10 * time.Second)
	for {
		starts, ends := h.sessions()
		if len(starts) >= 2 {
			// The healer notes the end a little after the probe, so half the
			// maximum stands for it (the minimum is 10 ms).
			if gap := starts[1].Sub(ends[0]); gap < cfg.MaxBackoff/2 {
				t.Fatalf("reconnected after %s, want about %s", gap, cfg.MaxBackoff)
			}
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("sessions started %d, ended %d: the flood did not end the session", len(starts), len(ends))
		}
		time.Sleep(10 * time.Millisecond)
	}
}

// Up to the bound, the session stays up.
func TestMessagesWithinTheBoundKeepTheSession(t *testing.T) {
	h := &chattyHealer{n: MaxHealerMessagesPerMinute - 1}
	addr := startFlood(t, h)
	l := runLink(t, testConfig(addr))
	waitStatus(t, l, "ready")
	time.Sleep(300 * time.Millisecond)
	if starts, ends := h.sessions(); len(starts) != 1 || len(ends) != 0 {
		t.Fatalf("sessions started %d, ended %d", len(starts), len(ends))
	}
}

// burstHealer welcomes the probe, sends n heartbeats and ends the stream.
type burstHealer struct {
	healsv1.UnimplementedProbeLinkServer
	n int
}

func (h *burstHealer) Connect(stream grpc.BidiStreamingServer[healsv1.ProbeMessage, healsv1.HealerMessage]) error {
	msg, err := stream.Recv()
	if err != nil {
		return nil
	}
	w := &healsv1.Welcome{SessionId: sessionFor(msg.GetHello(), "s-burst"), HeartbeatSeconds: 60}
	_ = stream.Send(&healsv1.HealerMessage{Body: &healsv1.HealerMessage_Welcome{Welcome: w}})
	for range h.n {
		if stream.Send(&healsv1.HealerMessage{Body: &healsv1.HealerMessage_Heartbeat{Heartbeat: &healsv1.Heartbeat{}}}) != nil {
			return nil
		}
	}
	return nil
}

// messages is a log handler that passes on each record's message.
type messages chan string

func (m messages) Enabled(context.Context, slog.Level) bool { return true }
func (m messages) WithAttrs([]slog.Attr) slog.Handler       { return m }
func (m messages) WithGroup(string) slog.Handler            { return m }
func (m messages) Handle(_ context.Context, rec slog.Record) error {
	select {
	case m <- rec.Message:
	default:
	}
	return nil
}

// The bound on the healer's messages holds across sessions: a healer that
// sends most of it, ends the session and lets the probe reconnect doesn't
// get a new minute with each session.
func TestTheHealerMessageBoundHoldsAcrossSessions(t *testing.T) {
	addr := startFlood(t, &burstHealer{n: MaxHealerMessagesPerMinute * 6 / 10})
	logs := make(messages, 1000)
	cfg := testConfig(addr)
	cfg.MinBackoff, cfg.MaxBackoff = 10*time.Millisecond, 50*time.Millisecond
	cfg.Log = slog.New(logs)
	runLink(t, cfg)
	deadline := time.After(20 * time.Second)
	for {
		select {
		case m := <-logs:
			if strings.Contains(m, "too many messages") {
				return
			}
		case <-deadline:
			t.Fatal("sessions of 600 messages each, one after another, were never taken as a flood")
		}
	}
}
