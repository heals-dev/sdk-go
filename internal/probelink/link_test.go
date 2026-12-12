package probelink

import (
	"context"
	"io"
	"log/slog"
	"net"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	healsv1 "github.com/heals-dev/sdk-go/internal/healsv1"
	"google.golang.org/grpc"
)

// fakeHealer records what probes send and answers Hello with Welcome or Refusal.
type fakeHealer struct {
	healsv1.UnimplementedProbeLinkServer
	refuse bool
	got    chan *healsv1.ProbeMessage
}

func (f *fakeHealer) Connect(stream grpc.BidiStreamingServer[healsv1.ProbeMessage, healsv1.HealerMessage]) error {
	for {
		msg, err := stream.Recv()
		if err != nil {
			return nil
		}
		f.got <- msg
		if msg.GetHello() == nil {
			continue
		}
		if f.refuse {
			_ = stream.Send(&healsv1.HealerMessage{Body: &healsv1.HealerMessage_Refusal{Refusal: &healsv1.Refusal{Reason: "nope"}}})
			return nil
		}
		w := &healsv1.Welcome{SessionId: sessionFor(msg.GetHello(), "s-1"), MaxBatchSize: 2, HeartbeatSeconds: 1}
		if err := stream.Send(&healsv1.HealerMessage{Body: &healsv1.HealerMessage_Welcome{Welcome: w}}); err != nil {
			return err
		}
	}
}

func startHealer(t *testing.T, addr string, refuse bool) (*fakeHealer, string, func()) {
	t.Helper()
	if addr == "" {
		addr = "127.0.0.1:0"
	}
	lis, err := net.Listen("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	f := &fakeHealer{refuse: refuse, got: make(chan *healsv1.ProbeMessage, 100)}
	srv := grpc.NewServer()
	healsv1.RegisterProbeLinkServer(srv, f)
	go func() { _ = srv.Serve(lis) }()
	var once sync.Once
	stop := func() { once.Do(srv.Stop) }
	t.Cleanup(stop)
	return f, lis.Addr().String(), stop
}

func quiet() *slog.Logger { return slog.New(slog.NewTextHandler(io.Discard, nil)) }

func testConfig(addr string) Config {
	return Config{Addr: addr, Patient: "checkout", ProbeKind: "k8s", ProbeVersion: "test", FlushEvery: 20 * time.Millisecond, MinBackoff: 20 * time.Millisecond, MaxBackoff: 300 * time.Millisecond, Log: quiet()}
}

func sig(id string) *healsv1.Signal { return &healsv1.Signal{Id: id, Patient: "checkout"} }

func next(t *testing.T, f *fakeHealer, want func(*healsv1.ProbeMessage) bool) *healsv1.ProbeMessage {
	t.Helper()
	deadline := time.After(5 * time.Second)
	for {
		select {
		case m := <-f.got:
			if want(m) {
				return m
			}
		case <-deadline:
			t.Fatal("timed out waiting for a message")
		}
	}
}

func waitStatus(t *testing.T, l *Link, status string) {
	t.Helper()
	for i := 0; i < 250; i++ {
		if l.Stats().Status == status {
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatalf("status never became %q (is %q)", status, l.Stats().Status)
}

func isHello(m *healsv1.ProbeMessage) bool     { return m.GetHello() != nil }
func isBatch(m *healsv1.ProbeMessage) bool     { return m.GetSignals() != nil }
func isHeartbeat(m *healsv1.ProbeMessage) bool { return m.GetHeartbeat() != nil }

func TestHelloWelcomeBatchesAndHeartbeats(t *testing.T) {
	f, addr, _ := startHealer(t, "", false)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	l := New(testConfig(addr))
	for _, id := range []string{"a", "b", "c"} {
		l.Enqueue(sig(id))
	}
	go l.Run(ctx)

	h := next(t, f, isHello).GetHello()
	if h.GetPatient() != "checkout" || h.GetProbeKind() != "k8s" || h.GetProtocolVersion() != ProtocolVersion {
		t.Errorf("hello: %+v", h)
	}
	waitStatus(t, l, "ready")
	if l.Stats().Session != sessionFor(h, "s-1") {
		t.Errorf("session: %q", l.Stats().Session)
	}

	// Three signals, buffered before the link connects, with a healer max
	// batch of 2: the first flush sends them as two batches, in order.
	// (Enqueued while the link runs, a flush tick could fall between them.)
	b1 := next(t, f, isBatch).GetSignals().GetSignals()
	b2 := next(t, f, isBatch).GetSignals().GetSignals()
	if len(b1) != 2 || b1[0].GetId() != "a" || b1[1].GetId() != "b" || len(b2) != 1 || b2[0].GetId() != "c" {
		t.Errorf("batches: %v %v", b1, b2)
	}
	next(t, f, isHeartbeat)
	if s := l.Stats(); s.Sent != 3 || s.Buffered != 0 {
		t.Errorf("stats: %+v", s)
	}
}

func TestBufferIsBoundedAndDropsAreReported(t *testing.T) {
	cfg := testConfig("127.0.0.1:1")
	cfg.MaxBuffer = 2
	l := New(cfg)
	for _, id := range []string{"a", "b", "c", "d"} {
		l.Enqueue(sig(id))
	}
	if s := l.Stats(); s.Buffered != 2 || s.Dropped != 2 {
		t.Fatalf("stats: %+v", s)
	}

	batch, dropped := l.take(10)
	if len(batch) != 2 || batch[0].GetId() != "c" || dropped != 2 {
		t.Errorf("take: %v %d", batch, dropped)
	}

	// An unsent batch goes back in front, and its drop count is kept.
	l.Enqueue(sig("e"))
	l.putBack(batch, dropped)
	if s := l.Stats(); s.Buffered != 2 || s.Dropped != 3 {
		t.Errorf("after putBack: %+v", s)
	}
	batch, _ = l.take(10)
	if batch[0].GetId() != "d" || batch[1].GetId() != "e" {
		t.Errorf("order after putBack: %v", batch)
	}
}

func TestBuffersWhileHealerIsDownThenDelivers(t *testing.T) {
	// Reserve a port, then free it so nothing is listening yet.
	lis, _ := net.Listen("tcp", "127.0.0.1:0")
	addr := lis.Addr().String()
	lis.Close()

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	l := New(testConfig(addr))
	go l.Run(ctx)

	l.Enqueue(sig("early"))
	time.Sleep(100 * time.Millisecond)
	if l.Stats().Status == "ready" || l.Stats().Buffered != 1 {
		t.Fatalf("stats before healer: %+v", l.Stats())
	}

	f, _, _ := startHealer(t, addr, false)
	m := next(t, f, isBatch)
	if m.GetSignals().GetSignals()[0].GetId() != "early" {
		t.Errorf("got %v", m)
	}
}

func TestReconnectsAfterHealerGoesAway(t *testing.T) {
	f, addr, stop := startHealer(t, "", false)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	l := New(testConfig(addr))
	go l.Run(ctx)
	waitStatus(t, l, "ready")

	stop()
	waitStatus(t, l, "disconnected")
	l.Enqueue(sig("during-outage"))

	f2, _, _ := startHealer(t, addr, false)
	_ = f
	m := next(t, f2, isBatch)
	if m.GetSignals().GetSignals()[0].GetId() != "during-outage" {
		t.Errorf("got %v", m)
	}
}

func TestRefusalBacksOffToTheMaximum(t *testing.T) {
	f, addr, _ := startHealer(t, "", true)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	cfg := testConfig(addr)
	cfg.MaxBackoff = 2 * time.Second
	l := New(cfg)
	go l.Run(ctx)

	next(t, f, isHello)
	select {
	case m := <-f.got:
		if isHello(m) {
			t.Fatal("reconnected right after a refusal instead of backing off")
		}
	case <-time.After(700 * time.Millisecond):
	}
}

func TestRunStopsWithContext(t *testing.T) {
	_, addr, _ := startHealer(t, "", false)
	ctx, cancel := context.WithCancel(context.Background())
	l := New(testConfig(addr))
	done := make(chan struct{})
	go func() { l.Run(ctx); close(done) }()
	waitStatus(t, l, "ready")
	cancel()
	select {
	case <-done:
	case <-time.After(3 * time.Second):
		t.Fatal("Run did not return after cancel")
	}
}

func TestDefaults(t *testing.T) {
	l := New(Config{Addr: "x", Patient: "p"})
	if l.cfg.MaxBuffer != 1000 || l.cfg.FlushEvery != 500*time.Millisecond || l.cfg.MinBackoff != 500*time.Millisecond || l.cfg.MaxBackoff != 30*time.Second || l.cfg.Log == nil {
		t.Errorf("defaults: %+v", l.cfg)
	}
}

// flakyHealer welcomes every probe and hangs up at once, counting sessions.
type flakyHealer struct {
	healsv1.UnimplementedProbeLinkServer
	sessions atomic.Int32
}

func (h *flakyHealer) Connect(stream grpc.BidiStreamingServer[healsv1.ProbeMessage, healsv1.HealerMessage]) error {
	msg, err := stream.Recv()
	if err != nil {
		return nil
	}
	w := &healsv1.Welcome{SessionId: sessionFor(msg.GetHello(), "s-flaky"), HeartbeatSeconds: 60}
	_ = stream.Send(&healsv1.HealerMessage{Body: &healsv1.HealerMessage_Welcome{Welcome: w}})
	h.sessions.Add(1)
	return nil
}

func serveFlaky(t *testing.T) (*flakyHealer, Config) {
	t.Helper()
	h := &flakyHealer{}
	lis, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	srv := grpc.NewServer()
	healsv1.RegisterProbeLinkServer(srv, h)
	go func() { _ = srv.Serve(lis) }()
	t.Cleanup(srv.Stop)
	cfg := testConfig(lis.Addr().String())
	cfg.MinBackoff, cfg.MaxBackoff = 20*time.Millisecond, 5*time.Second
	return h, cfg
}

// A healer that ends every session right after Welcome gets a probe that
// backs off further each time, not one that reconnects at the minimum: a
// Welcome alone doesn't start the backoff over.
func TestSessionsEndedAfterWelcomeBackOff(t *testing.T) {
	h, cfg := serveFlaky(t)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go New(cfg).Run(ctx)
	time.Sleep(2 * time.Second)
	// Waits of 20, 40, ... 1280 ms (at least) allow 7 sessions in 2 s.
	if n := h.sessions.Load(); n > 7 {
		t.Fatalf("%d sessions in 2 s: the backoff started over after sessions cut at Welcome", n)
	}
}

// A session that stayed up MaxBackoff after its Welcome starts the
// backoff over: a link cut after a healthy run reconnects at the minimum,
// not at the maximum it doubled to.
func TestBackoffStartsOverAfterAStableSession(t *testing.T) {
	h, cfg := serveFlaky(t)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	l := New(cfg)
	l.stableAfter = 0 // every session counts as stable
	go l.Run(ctx)
	// Without the reset, 10 sessions take at least 20 ms * (2^9 - 1), 10 s.
	deadline := time.Now().Add(5 * time.Second)
	for h.sessions.Load() < 10 {
		if time.Now().After(deadline) {
			t.Fatalf("%d sessions in 5 s: the backoff kept doubling after stable sessions", h.sessions.Load())
		}
		time.Sleep(10 * time.Millisecond)
	}
}

// A session must stay up MaxBackoff to start the backoff over: a healer
// that ends each session sooner gets reconnects no more often than at the
// longest backoff.
func TestASessionIsStableAfterTheLongestBackoff(t *testing.T) {
	if l := New(Config{Addr: "x", Patient: "p"}); l.stableAfter != 30*time.Second {
		t.Errorf("default: stable after %s, want MaxBackoff (30 s)", l.stableAfter)
	}
	if l := New(Config{Addr: "x", Patient: "p", MaxBackoff: 2 * time.Minute}); l.stableAfter != 2*time.Minute {
		t.Errorf("stable after %s, want MaxBackoff (2 min)", l.stableAfter)
	}
}
