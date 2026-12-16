package heals

import (
	"context"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/tls"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/heals-dev/sdk-go/internal/admission"
	healsv1 "github.com/heals-dev/sdk-go/internal/healsv1"
	"google.golang.org/grpc"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/structpb"
	"google.golang.org/protobuf/types/known/timestamppb"
)

// fakeHealer speaks protocol 1.2: Welcome with its version, acks when ack is
// set, and pushes whatever the test sends on out to the current stream.
type fakeHealer struct {
	healsv1.UnimplementedProbeLinkServer
	ack     atomic.Bool
	hello   chan *healsv1.Hello
	batches chan *healsv1.SignalBatch
	results chan *healsv1.TreatmentResult
	out     chan *healsv1.HealerMessage
	session atomic.Value // the session id of the last Welcome
}

// bind signs a step for the session this fake healer opened last.
func (h *fakeHealer) bind(mod func(*healsv1.TreatmentStep)) func(*healsv1.TreatmentStep) {
	return func(s *healsv1.TreatmentStep) {
		s.SessionId, _ = h.session.Load().(string)
		if mod != nil {
			mod(s)
		}
	}
}

func (h *fakeHealer) Connect(stream grpc.BidiStreamingServer[healsv1.ProbeMessage, healsv1.HealerMessage]) error {
	ctx := stream.Context()
	go func() {
		for {
			select {
			case m := <-h.out:
				_ = stream.Send(m)
			case <-ctx.Done():
				return
			}
		}
	}()
	for {
		msg, err := stream.Recv()
		if err != nil {
			return nil
		}
		switch {
		case msg.GetHello() != nil:
			h.hello <- msg.GetHello()
			sid := hex.EncodeToString(msg.GetHello().GetProbeNonce()) + ".s"
			h.session.Store(sid)
			w := &healsv1.Welcome{SessionId: sid, MaxBatchSize: 50, HeartbeatSeconds: 60, ProtocolVersion: "1.3"}
			h.out <- &healsv1.HealerMessage{Body: &healsv1.HealerMessage_Welcome{Welcome: w}}
		case msg.GetSignals() != nil:
			b := msg.GetSignals()
			h.batches <- b
			if h.ack.Load() {
				a := &healsv1.BatchAck{BatchId: b.GetBatchId(), Accepted: uint32(len(b.GetSignals()))}
				h.out <- &healsv1.HealerMessage{Body: &healsv1.HealerMessage_BatchAck{BatchAck: a}}
			}
		case msg.GetTreatmentResult() != nil:
			h.results <- msg.GetTreatmentResult()
		}
	}
}

func startHealer(t *testing.T, addr string, ack bool) (*fakeHealer, string, func()) {
	t.Helper()
	if addr == "" {
		addr = "127.0.0.1:0"
	}
	lis, err := net.Listen("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	h := &fakeHealer{hello: make(chan *healsv1.Hello, 4), batches: make(chan *healsv1.SignalBatch, 50),
		results: make(chan *healsv1.TreatmentResult, 10), out: make(chan *healsv1.HealerMessage, 50)}
	h.ack.Store(ack)
	srv := grpc.NewServer()
	healsv1.RegisterProbeLinkServer(srv, h)
	go func() { _ = srv.Serve(lis) }()
	var once sync.Once
	stop := func() { once.Do(srv.Stop) }
	t.Cleanup(stop)
	return h, lis.Addr().String(), stop
}

// healerKey is a throwaway ML-DSA-87 key, with its public file for pinning.
type healerKey struct {
	sk   *mldsa.PrivateKey
	file string
}

func newKey(t *testing.T) healerKey {
	t.Helper()
	sk, err := mldsa.GenerateKey(mldsa.MLDSA87())
	if err != nil {
		t.Fatal(err)
	}
	f := filepath.Join(t.TempDir(), "healer.pub.json")
	pub, _ := json.Marshal(map[string]string{"key_id": "healer-1", "algorithm": "ml-dsa-87", "public": base64.StdEncoding.EncodeToString(sk.PublicKey().Bytes())})
	if err := os.WriteFile(f, pub, 0o600); err != nil {
		t.Fatal(err)
	}
	return healerKey{sk, f}
}

func (k healerKey) treatment(t *testing.T, mod func(*healsv1.TreatmentStep)) *healsv1.HealerMessage {
	t.Helper()
	nonce := make([]byte, 16)
	_, _ = rand.Read(nonce)
	params, _ := structpb.NewStruct(map[string]any{"by": 2})
	s := &healsv1.TreatmentStep{
		TreatmentId: "t1", Patient: "checkout", Action: healsv1.Action_ACTION_APPLY, Remedy: "bump",
		Params: params, IssuedAt: timestamppb.Now(), ExpiresAt: timestamppb.New(time.Now().Add(time.Minute)), Nonce: nonce,
		// The fake healer's Welcome names session "s" (protocol 1.3).
		SessionId: "s",
	}
	if mod != nil {
		mod(s)
	}
	payload, _ := proto.Marshal(s)
	sig, err := k.sk.Sign(nil, payload, nil)
	if err != nil {
		t.Fatal(err)
	}
	env := &healsv1.SignedEnvelope{Payload: payload, KeyId: "healer-1", Signature: sig, Algorithm: "ml-dsa-87"}
	return &healsv1.HealerMessage{Body: &healsv1.HealerMessage_Treatment{Treatment: &healsv1.TreatmentRequest{Envelope: env}}}
}

type counter struct {
	mu sync.Mutex
	n  int
}

func (c *counter) get() int { c.mu.Lock(); defer c.mu.Unlock(); return c.n }

func probe(t *testing.T, addr string, keys []string, c *counter) *Probe {
	t.Helper()
	p, err := New(Config{
		Patient: "checkout", Healer: addr, HealerKeys: keys,
		FlushEvery: 20 * time.Millisecond, MinBackoff: 20 * time.Millisecond, MaxBackoff: 200 * time.Millisecond,
		RemedyTimeout: 200 * time.Millisecond, Log: slog.New(slog.NewTextHandler(io.Discard, nil)),
	})
	if err != nil {
		t.Fatal(err)
	}
	err = p.Remedy(Remedy{
		Name: "bump", Level: 2, Description: "Adds to a counter.",
		Validate: func(params map[string]any) error {
			if _, ok := params["by"].(float64); !ok {
				return errors.New("by must be a number")
			}
			return nil
		},
		Apply: func(_ context.Context, params map[string]any) (any, error) {
			by := int(params["by"].(float64))
			c.mu.Lock()
			c.n += by
			c.mu.Unlock()
			return by, nil
		},
		Rollback: func(_ context.Context, undo any) error {
			c.mu.Lock()
			c.n -= undo.(int)
			c.mu.Unlock()
			return nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	p.Start(ctx)
	return p
}

func recv[T any](t *testing.T, ch chan T) T {
	t.Helper()
	select {
	case v := <-ch:
		return v
	case <-time.After(5 * time.Second):
		t.Fatal("timed out")
	}
	var zero T
	return zero
}

func waitFor(t *testing.T, cond func() bool) {
	t.Helper()
	for range 250 {
		if cond() {
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatal("condition not met")
}

func TestHelloRemediesAndSignalsWithAcks(t *testing.T) {
	h, addr, _ := startHealer(t, "", true)
	p := probe(t, addr, nil, &counter{})

	hello := recv(t, h.hello)
	if hello.GetProbeKind() != "sdk-go" || hello.GetProtocolVersion() != "1.4" {
		t.Fatalf("hello: %v", hello)
	}
	if rs := hello.GetRemedies(); len(rs) != 1 || rs[0].GetName() != "bump" || rs[0].GetLevel() != 2 ||
		rs[0].GetReversibility() != healsv1.Reversibility_REVERSIBILITY_REVERSIBLE {
		t.Fatalf("remedies: %v", rs)
	}
	waitFor(t, func() bool { return p.Status().State == "ready" })

	if err := p.Crash("worker", "orders", errors.New("boom")); err != nil {
		t.Fatal(err)
	}
	b := recv(t, h.batches)
	s := b.GetSignals()[0]
	if b.GetBatchId() != 1 || s.GetType() != "heals.signal.crash" || s.GetPatient() != "checkout" || len(s.GetFingerprint()) != 16 {
		t.Fatalf("batch: %v", b)
	}
	if s.GetData().AsMap()["reason"] != "boom" {
		t.Fatalf("data: %v", s.GetData())
	}
	waitFor(t, func() bool { return p.Status().Pending == 0 })
}

func TestUnackedSignalsAreResentAfterReconnect(t *testing.T) {
	h, addr, stop := startHealer(t, "", false)
	p := probe(t, addr, nil, &counter{})
	recv(t, h.hello)
	waitFor(t, func() bool { return p.Status().State == "ready" })

	_ = p.Signal(Signal{Kind: "vital", Source: "worker", Subject: "queue", Severity: "warning"})
	first := recv(t, h.batches)
	waitFor(t, func() bool { return p.Status().Pending == 1 })

	stop()
	waitFor(t, func() bool { return p.Status().State != "ready" })
	h2, _, _ := startHealer(t, addr, true)
	recv(t, h2.hello)
	again := recv(t, h2.batches)
	if again.GetBatchId() != first.GetBatchId() || again.GetSignals()[0].GetId() != first.GetSignals()[0].GetId() {
		t.Fatalf("resent %v, want %v", again, first)
	}
	waitFor(t, func() bool { return p.Status().Pending == 0 })
}

func TestSignedTreatmentRunsAndIsUndone(t *testing.T) {
	h, addr, _ := startHealer(t, "", true)
	key := newKey(t)
	c := &counter{}
	p := probe(t, addr, []string{key.file}, c)
	recv(t, h.hello)
	waitFor(t, func() bool { return p.Status().State == "ready" })

	h.out <- key.treatment(t, h.bind(nil))
	r := recv(t, h.results)
	if r.GetOutcome() != healsv1.Outcome_OUTCOME_APPLIED || len(r.GetUndoRef()) != 32 || c.get() != 2 {
		t.Fatalf("apply: %v, count %d", r, c.get())
	}
	h.out <- key.treatment(t, h.bind(func(s *healsv1.TreatmentStep) {
		s.Action, s.UndoRef, s.StepIndex, s.Params = healsv1.Action_ACTION_ROLLBACK, r.GetUndoRef(), 1000, nil
	}))
	if u := recv(t, h.results); u.GetOutcome() != healsv1.Outcome_OUTCOME_ROLLED_BACK || c.get() != 0 {
		t.Fatalf("undo: %v, count %d", u, c.get())
	}
}

func TestRefusals(t *testing.T) {
	h, addr, _ := startHealer(t, "", true)
	key, other := newKey(t), newKey(t)
	c := &counter{}
	p := probe(t, addr, []string{key.file}, c)
	recv(t, h.hello)
	waitFor(t, func() bool { return p.Status().State == "ready" })

	want := func(msg *healsv1.HealerMessage, reason healsv1.RejectReason) {
		t.Helper()
		h.out <- msg
		if r := recv(t, h.results); r.GetOutcome() != healsv1.Outcome_OUTCOME_REJECTED || r.GetRejectReason() != reason {
			t.Fatalf("want %v, got %v", reason, r)
		}
	}
	want(other.treatment(t, h.bind(nil)), healsv1.RejectReason_REJECT_REASON_BAD_SIGNATURE)
	want(key.treatment(t, h.bind(func(s *healsv1.TreatmentStep) { s.Remedy = "drop_tables" })), healsv1.RejectReason_REJECT_REASON_UNKNOWN_REMEDY)
	want(key.treatment(t, h.bind(func(s *healsv1.TreatmentStep) { s.Patient = "payments" })), healsv1.RejectReason_REJECT_REASON_PATIENT_MISMATCH)
	want(key.treatment(t, h.bind(func(s *healsv1.TreatmentStep) { s.Params, _ = structpb.NewStruct(map[string]any{"by": "two"}) })), healsv1.RejectReason_REJECT_REASON_INVALID_PARAMS)
	p.SetKillSwitch(true)
	want(key.treatment(t, h.bind(nil)), healsv1.RejectReason_REJECT_REASON_KILL_SWITCH)
	p.SetKillSwitch(false)
	if c.get() != 0 {
		t.Fatalf("nothing should have run; count %d", c.get())
	}
}

func TestWithoutPinnedKeysNothingRuns(t *testing.T) {
	h, addr, _ := startHealer(t, "", true)
	key := newKey(t)
	c := &counter{}
	p := probe(t, addr, nil, c)
	recv(t, h.hello)
	waitFor(t, func() bool { return p.Status().State == "ready" })
	h.out <- key.treatment(t, h.bind(nil))
	if r := recv(t, h.results); r.GetRejectReason() != healsv1.RejectReason_REJECT_REASON_BAD_SIGNATURE || c.get() != 0 {
		t.Fatalf("got %v", r)
	}
}

func TestRemediesThatPanicOrHangAreFailures(t *testing.T) {
	key := newKey(t)
	keys, err := admission.ReadPinned(key.file)
	if err != nil {
		t.Fatal(err)
	}
	remedies := map[string]Remedy{
		"panics": {Name: "panics", Description: "x", Reversibility: ForwardOnly, Apply: func(context.Context, map[string]any) (any, error) { panic("oops") }},
		"hangs": {Name: "hangs", Description: "x", Reversibility: ForwardOnly, Apply: func(ctx context.Context, _ map[string]any) (any, error) {
			<-ctx.Done()
			time.Sleep(10 * time.Millisecond)
			return nil, nil
		}},
	}
	e := newExecutor(Config{Patient: "checkout", RemedyTimeout: 100 * time.Millisecond, Log: slog.New(slog.NewTextHandler(io.Discard, nil))}, keys, remedies)
	env := func(remedy string) *healsv1.SignedEnvelope {
		return key.treatment(t, func(s *healsv1.TreatmentStep) { s.Remedy = remedy }).GetTreatment().GetEnvelope()
	}
	if r := e.handle(context.Background(), "checkout", "s", env("panics")); r.GetOutcome() != healsv1.Outcome_OUTCOME_FAILED || r.GetDetail() != "remedy panicked: oops" {
		t.Fatalf("panic: %v", r)
	}
	if r := e.handle(context.Background(), "checkout", "s", env("hangs")); r.GetOutcome() != healsv1.Outcome_OUTCOME_FAILED || !strings.HasPrefix(r.GetDetail(), "overran deadline") {
		t.Fatalf("hang: %v", r)
	}
}

// A remedy that completes after its deadline is reported FAILED, but its
// undo is kept under the reported ref, so the healer can still roll it back;
// and an undo is used up when its rollback starts, so it can't run twice.
func TestALateRemedyKeepsItsUndoAndUndoRunsOnce(t *testing.T) {
	key := newKey(t)
	keys, err := admission.ReadPinned(key.file)
	if err != nil {
		t.Fatal(err)
	}
	var mu sync.Mutex
	var rolledBack []any
	remedies := map[string]Remedy{
		"slow": {Name: "slow", Description: "x", Reversibility: Reversible,
			Apply: func(ctx context.Context, _ map[string]any) (any, error) {
				<-ctx.Done()
				time.Sleep(50 * time.Millisecond)
				return "previous", nil
			},
			Rollback: func(_ context.Context, undo any) error {
				mu.Lock()
				defer mu.Unlock()
				rolledBack = append(rolledBack, undo)
				return errors.New("target busy")
			}},
	}
	e := newExecutor(Config{Patient: "checkout", RemedyTimeout: 100 * time.Millisecond, Log: slog.New(slog.NewTextHandler(io.Discard, nil))}, keys, remedies)
	apply := key.treatment(t, func(s *healsv1.TreatmentStep) { s.Remedy = "slow" }).GetTreatment().GetEnvelope()
	r := e.handle(context.Background(), "checkout", "s", apply)
	if r.GetOutcome() != healsv1.Outcome_OUTCOME_FAILED || r.GetUndoRef() == "" || !strings.HasPrefix(r.GetDetail(), "overran deadline") {
		t.Fatalf("late apply: %v", r)
	}
	ref := r.GetUndoRef()
	waitFor(t, func() bool {
		e.mu.Lock()
		defer e.mu.Unlock()
		_, ok := e.undo[ref]
		return ok
	})
	rollback := func() *healsv1.TreatmentResult {
		env := key.treatment(t, func(s *healsv1.TreatmentStep) {
			s.Remedy, s.Action, s.UndoRef = "slow", healsv1.Action_ACTION_ROLLBACK, ref
		}).GetTreatment().GetEnvelope()
		return e.handle(context.Background(), "checkout", "s", env)
	}
	if r := rollback(); r.GetOutcome() != healsv1.Outcome_OUTCOME_FAILED || r.GetDetail() != "target busy" {
		t.Fatalf("first rollback: %v", r)
	}
	if r := rollback(); r.GetOutcome() != healsv1.Outcome_OUTCOME_REJECTED {
		t.Fatalf("a used undo must not run again: %v", r)
	}
	mu.Lock()
	defer mu.Unlock()
	if len(rolledBack) != 1 || rolledBack[0] != "previous" {
		t.Fatalf("rollbacks: %v", rolledBack)
	}
}

func TestConfigAndRemedyChecks(t *testing.T) {
	if _, err := New(Config{Patient: "p"}); err == nil {
		t.Error("New without a healer address must fail")
	}
	if _, err := New(Config{Patient: "p", Healer: "127.0.0.1:1", HealerKeys: []string{"/nonexistent.json"}}); err == nil {
		t.Error("New with a missing key file must fail")
	}
	p, _ := New(Config{Patient: "p", Healer: "127.0.0.1:1"})
	noop := func(context.Context, map[string]any) (any, error) { return nil, nil }
	bad := []Remedy{
		{Description: "x", Apply: noop},
		{Name: "a", Apply: noop},
		{Name: "a", Description: "x"},
		{Name: "a", Description: "x", Level: 5, Apply: noop},
		{Name: "a", Description: "x", Apply: noop}, // reversible by default, so it needs Rollback
	}
	for i, r := range bad {
		if err := p.Remedy(r); err == nil {
			t.Errorf("remedy %d: want an error", i)
		}
	}
	ok := Remedy{Name: "restart", Description: "x", Reversibility: ForwardOnly, Apply: noop}
	if err := p.Remedy(ok); err != nil {
		t.Fatal(err)
	}
	if err := p.Remedy(ok); err == nil {
		t.Error("a duplicate name must fail")
	}
	if err := p.Signal(Signal{Kind: "crash", Source: "w"}); err == nil {
		t.Error("signals before Start must fail")
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	p.Start(ctx)
	if err := p.Remedy(Remedy{Name: "late", Description: "x", Reversibility: ForwardOnly, Apply: noop}); err == nil {
		t.Error("remedies after Start must fail")
	}
	if err := p.Signal(Signal{Kind: "crash", Source: "w", Severity: "fatal"}); err == nil {
		t.Error("an unknown severity must fail")
	}
	if err := p.Signal(Signal{Source: "w"}); err == nil {
		t.Error("a signal without a kind must fail")
	}
}

func TestBadUTF8NeverStopsTheLink(t *testing.T) {
	h, addr, _ := startHealer(t, "", true)
	p := probe(t, addr, nil, &counter{})
	waitFor(t, func() bool { return p.Status().State == "ready" })

	bad := "ord\xffers"
	if err := p.Signal(Signal{Kind: "vit\xc3", Source: "work\xfeer", Subject: bad}); err != nil {
		t.Fatal(err)
	}
	// A reason of 199 ASCII bytes and a 2-byte rune: a byte cut would split it.
	long := strings.Repeat("a", 199) + "é" + "\xff"
	if err := p.Crash("worker", "orders", errors.New(long)); err != nil {
		t.Fatalf("crash with a long non-ASCII reason: %v", err)
	}
	got := map[string]*healsv1.Signal{}
	for len(got) < 2 {
		for _, s := range recv(t, h.batches).GetSignals() {
			got[s.GetType()] = s
		}
	}
	s := got["heals.signal.vit�"]
	if s == nil || s.GetSource() != "work�er" || s.GetSubject() != "ord�ers" {
		t.Fatalf("signals: %v", got)
	}
	reason := got["heals.signal.crash"].GetData().AsMap()["reason"].(string)
	if reason != strings.Repeat("a", 199) || !utf8.ValidString(reason) {
		t.Fatalf("reason cut mid-rune: %q", reason)
	}
	if err := p.Crash("worker", "orders", errors.New("after")); err != nil {
		t.Fatal(err)
	}
	if r := recv(t, h.batches).GetSignals()[0].GetData().AsMap()["reason"]; r != "after" {
		t.Fatalf("the link stopped after a bad signal: %v", r)
	}
}

func TestCutKeepsRunesWhole(t *testing.T) {
	cases := map[string]string{"héllo": "h", "ab": "ab", "a\xffb": "a�b", "日本": ""}
	for in, want := range cases {
		n := 2
		if in == "a\xffb" {
			n = 10
		}
		if got := cut(in, n); got != want {
			t.Errorf("cut(%q, %d) = %q, want %q", in, n, got, want)
		}
	}
}

func TestPlaintextOnlyToALoopbackHealer(t *testing.T) {
	for _, addr := range []string{"healer.internal:7443", "10.1.2.3:7443"} {
		if _, err := New(Config{Patient: "p", Healer: addr}); err == nil || !strings.Contains(err.Error(), "loopback") {
			t.Errorf("%s in plaintext: %v", addr, err)
		}
	}
	if _, err := New(Config{Patient: "p", Healer: "healer.internal:7443", TLS: &tls.Config{MinVersion: tls.VersionTLS13}}); err != nil {
		t.Errorf("TLS to a remote healer: %v", err)
	}
	if _, err := New(Config{Patient: "p\xff", Healer: "127.0.0.1:1"}); err == nil {
		t.Error("a patient name that is not UTF-8 must fail")
	}
	noop := func(context.Context, map[string]any) (any, error) { return nil, nil }
	p, _ := New(Config{Patient: "p", Healer: "127.0.0.1:1"})
	if err := p.Remedy(Remedy{Name: "a", Description: "bad \xff", Apply: noop, Reversibility: ForwardOnly}); err == nil {
		t.Error("a remedy description that is not UTF-8 must fail")
	}
}

// A restart empties the nonce store, so a new executor refuses a step issued
// before it started (expired), and a step valid for too long or issued in
// the future is refused too.
func TestNoReplayAfterARestart(t *testing.T) {
	key := newKey(t)
	keys, err := admission.ReadPinned(key.file)
	if err != nil {
		t.Fatal(err)
	}
	runs := 0
	remedies := map[string]Remedy{"bump": {Name: "bump", Description: "x", Reversibility: ForwardOnly,
		Apply: func(context.Context, map[string]any) (any, error) { runs++; return nil, nil }}}
	cfg := Config{Patient: "checkout", Log: slog.New(slog.NewTextHandler(io.Discard, nil))}
	issued := time.Now().Add(-time.Minute)
	env := key.treatment(t, func(s *healsv1.TreatmentStep) { s.IssuedAt = timestamppb.New(issued) }).GetTreatment().GetEnvelope()

	first := newExecutor(cfg, keys, remedies)
	first.mono = func() time.Duration { return 2 * time.Minute } // running before the step was issued
	if r := first.handle(context.Background(), "checkout", "s", env); r.GetOutcome() != healsv1.Outcome_OUTCOME_APPLIED {
		t.Fatalf("first run: %v", r)
	}
	restarted := newExecutor(cfg, keys, remedies)
	if r := restarted.handle(context.Background(), "checkout", "s", env); r.GetRejectReason() != healsv1.RejectReason_REJECT_REASON_EXPIRED {
		t.Fatalf("after a restart: %v", r)
	}
	for name, mod := range map[string]func(*healsv1.TreatmentStep){
		"lifetime over 300 s":  func(s *healsv1.TreatmentStep) { s.ExpiresAt = timestamppb.New(time.Now().Add(10 * time.Minute)) },
		"issued in the future": func(s *healsv1.TreatmentStep) { s.IssuedAt = timestamppb.New(time.Now().Add(2 * time.Minute)) },
	} {
		r := restarted.handle(context.Background(), "checkout", "s", key.treatment(t, mod).GetTreatment().GetEnvelope())
		if r.GetRejectReason() != healsv1.RejectReason_REJECT_REASON_EXPIRED {
			t.Errorf("%s: %v", name, r)
		}
	}
	if runs != 1 {
		t.Fatalf("runs: %d", runs)
	}
}

// A step is admitted only on the session it was issued for (protocol 1.3).
// The audit's case: a step dated ahead of the probe's clock runs, the probe
// restarts before that time, and the restart bound alone would admit it
// again; the new session refuses it as a replay.
func TestStepsAreBoundToTheirSession(t *testing.T) {
	key := newKey(t)
	keys, err := admission.ReadPinned(key.file)
	if err != nil {
		t.Fatal(err)
	}
	runs := 0
	remedies := map[string]Remedy{"bump": {Name: "bump", Description: "x", Reversibility: ForwardOnly,
		Apply: func(context.Context, map[string]any) (any, error) { runs++; return nil, nil }}}
	cfg := Config{Patient: "checkout", Log: slog.New(slog.NewTextHandler(io.Discard, nil))}
	e := newExecutor(cfg, keys, remedies)
	for _, c := range []struct{ step, link string }{{"old", "s"}, {"", "s"}, {"s", ""}} {
		env := key.treatment(t, func(s *healsv1.TreatmentStep) { s.SessionId = c.step }).GetTreatment().GetEnvelope()
		if r := e.handle(context.Background(), "checkout", c.link, env); r.GetRejectReason() != healsv1.RejectReason_REJECT_REASON_REPLAY {
			t.Errorf("step %q on link %q: %v", c.step, c.link, r)
		}
	}

	ahead := key.treatment(t, func(s *healsv1.TreatmentStep) {
		s.IssuedAt = timestamppb.New(time.Now().Add(20 * time.Second))
		s.ExpiresAt = timestamppb.New(time.Now().Add(80 * time.Second))
	}).GetTreatment().GetEnvelope()
	if r := e.handle(context.Background(), "checkout", "s", ahead); r.GetOutcome() != healsv1.Outcome_OUTCOME_APPLIED {
		t.Fatalf("first run: %v", r)
	}
	restarted := newExecutor(cfg, keys, remedies)
	if r := restarted.handle(context.Background(), "checkout", "s-after-restart", ahead); r.GetRejectReason() != healsv1.RejectReason_REJECT_REASON_REPLAY {
		t.Fatalf("after a restart: %v, want a replay", r)
	}
	if runs != 1 {
		t.Fatalf("runs: %d", runs)
	}
}

// A step still queued when its session ends is refused, never run: its
// result and undo_ref could no longer reach the healer.
func TestAQueuedStepWhoseSessionEndedDoesNotRun(t *testing.T) {
	key := newKey(t)
	keys, err := admission.ReadPinned(key.file)
	if err != nil {
		t.Fatal(err)
	}
	var runs atomic.Int32
	release := make(chan struct{})
	remedies := map[string]Remedy{
		"hold": {Name: "hold", Description: "x", Reversibility: ForwardOnly,
			Apply: func(context.Context, map[string]any) (any, error) { <-release; return nil, nil }},
		"bump": {Name: "bump", Description: "x", Reversibility: ForwardOnly,
			Apply: func(context.Context, map[string]any) (any, error) { runs.Add(1); return nil, nil }},
	}
	e := newExecutor(Config{Patient: "checkout", Log: slog.New(slog.NewTextHandler(io.Discard, nil))}, keys, remedies)
	env := func(remedy string) *healsv1.SignedEnvelope {
		return key.treatment(t, func(s *healsv1.TreatmentStep) { s.Remedy = remedy }).GetTreatment().GetEnvelope()
	}

	sctx, endSession := context.WithCancel(context.Background())
	held := make(chan struct{})
	go func() { e.handle(sctx, "checkout", "s", env("hold")); close(held) }()
	time.Sleep(30 * time.Millisecond) // "hold" holds the executor

	queued := make(chan *healsv1.TreatmentResult, 1)
	go func() { queued <- e.handle(sctx, "checkout", "s", env("bump")) }()
	time.Sleep(30 * time.Millisecond) // "bump" waits for the executor

	endSession()
	close(release)
	<-held
	if r := <-queued; r.GetRejectReason() != healsv1.RejectReason_REJECT_REASON_REPLAY {
		t.Errorf("queued step: %v, want refused as a replay", r)
	}
	if n := runs.Load(); n != 0 {
		t.Errorf("the queued step's remedy ran %d times after its session ended", n)
	}

	// The remedy is never started with a context that is already done.
	started := false
	if err := safe(sctx, func(context.Context) error { started = true; return nil }); err == nil || started {
		t.Errorf("safe on a done context: err %v, started %v", err, started)
	}
}

// A step refused past the session check spends its nonce: sent again in the
// same session once the refusal no longer holds, it is a replay and doesn't
// run. One refused at the session check keeps it.
func TestARefusedStepSpendsItsNonce(t *testing.T) {
	key := newKey(t)
	keys, err := admission.ReadPinned(key.file)
	if err != nil {
		t.Fatal(err)
	}
	ran := 0
	remedies := map[string]Remedy{
		"bump": {Name: "bump", Description: "x", Reversibility: ForwardOnly,
			Apply: func(context.Context, map[string]any) (any, error) { ran++; return nil, nil }},
	}
	e := newExecutor(Config{Patient: "checkout", RemedyTimeout: time.Second, Log: slog.New(slog.NewTextHandler(io.Discard, nil))}, keys, remedies)
	env := func(session string) *healsv1.SignedEnvelope {
		return key.treatment(t, func(s *healsv1.TreatmentStep) { s.Remedy = "bump"; s.SessionId = session }).GetTreatment().GetEnvelope()
	}
	reason := func(r *healsv1.TreatmentResult) healsv1.RejectReason { return r.GetRejectReason() }

	killed := env("s")
	e.setKillSwitch(true)
	if r := e.handle(context.Background(), "checkout", "s", killed); reason(r) != healsv1.RejectReason_REJECT_REASON_KILL_SWITCH {
		t.Fatalf("kill switch on: %v", r)
	}
	e.setKillSwitch(false)
	if r := e.handle(context.Background(), "checkout", "s", killed); reason(r) != healsv1.RejectReason_REJECT_REASON_REPLAY {
		t.Fatalf("sent again: %v", r)
	}

	elsewhere := env("s")
	if r := e.handle(context.Background(), "checkout", "other", elsewhere); reason(r) != healsv1.RejectReason_REJECT_REASON_REPLAY {
		t.Fatalf("other session: %v", r)
	}
	if r := e.handle(context.Background(), "checkout", "s", elsewhere); r.GetOutcome() != healsv1.Outcome_OUTCOME_APPLIED {
		t.Fatalf("its own session: %v", r)
	}
	if ran != 1 {
		t.Fatalf("ran %d times, want 1", ran)
	}
}

func TestTheKillSwitchIsReadAgainBeforeTheRemedyRuns(t *testing.T) {
	key := newKey(t)
	keys, err := admission.ReadPinned(key.file)
	if err != nil {
		t.Fatal(err)
	}
	var e *executor
	ran := false
	remedies := map[string]Remedy{
		"flip": {Name: "flip", Description: "x", Reversibility: ForwardOnly,
			Validate: func(map[string]any) error { e.setKillSwitch(true); return nil },
			Apply:    func(context.Context, map[string]any) (any, error) { ran = true; return nil, nil }},
		"slow": {Name: "slow", Description: "x", Reversibility: ForwardOnly,
			Apply: func(ctx context.Context, _ map[string]any) (any, error) { <-ctx.Done(); return nil, nil }},
	}
	e = newExecutor(Config{Patient: "checkout", RemedyTimeout: 200 * time.Millisecond, Log: slog.New(slog.NewTextHandler(io.Discard, nil))}, keys, remedies)
	env := func(remedy string) *healsv1.SignedEnvelope {
		return key.treatment(t, func(s *healsv1.TreatmentStep) { s.Remedy = remedy }).GetTreatment().GetEnvelope()
	}
	if r := e.handle(context.Background(), "checkout", "s", env("flip")); r.GetRejectReason() != healsv1.RejectReason_REJECT_REASON_KILL_SWITCH || ran {
		t.Fatalf("flip: %v, ran %v", r, ran)
	}

	// Turning the switch on never waits for a running step.
	e.setKillSwitch(false)
	done := make(chan struct{})
	go func() { e.handle(context.Background(), "checkout", "s", env("slow")); close(done) }()
	time.Sleep(30 * time.Millisecond)
	start := time.Now()
	e.setKillSwitch(true)
	if d := time.Since(start); d > 10*time.Millisecond {
		t.Fatalf("setKillSwitch waited %s for the running step", d)
	}
	<-done
}

// Undo values are bounded by count and age: the oldest is forgotten first,
// and its rollback is refused as invalid_params, without running.
func TestUndoValuesAreBoundedByCountAndAge(t *testing.T) {
	key := newKey(t)
	keys, err := admission.ReadPinned(key.file)
	if err != nil {
		t.Fatal(err)
	}
	var rolledBack []any
	n := 0
	remedies := map[string]Remedy{"bump": {Name: "bump", Description: "x", Reversibility: Reversible,
		Apply:    func(context.Context, map[string]any) (any, error) { n++; return n, nil },
		Rollback: func(_ context.Context, undo any) error { rolledBack = append(rolledBack, undo); return nil }}}
	e := newExecutor(Config{Patient: "checkout", Log: slog.New(slog.NewTextHandler(io.Discard, nil))}, keys, remedies)
	e.maxUndo = 2
	clock := time.Now()
	fakeClocks(e, &clock, &clock)
	at := func(s *healsv1.TreatmentStep) {
		s.IssuedAt, s.ExpiresAt = timestamppb.New(clock), timestamppb.New(clock.Add(time.Minute))
	}
	var refs []string
	for range 3 {
		r := e.handle(context.Background(), "checkout", "s", key.treatment(t, at).GetTreatment().GetEnvelope())
		if r.GetOutcome() != healsv1.Outcome_OUTCOME_APPLIED {
			t.Fatalf("apply: %v", r)
		}
		refs = append(refs, r.GetUndoRef())
	}
	if len(e.undo) != 2 {
		t.Fatalf("undo entries: %d, want 2", len(e.undo))
	}
	rollback := func(ref string) *healsv1.TreatmentResult {
		env := key.treatment(t, func(s *healsv1.TreatmentStep) {
			at(s)
			s.Action, s.UndoRef = healsv1.Action_ACTION_ROLLBACK, ref
		}).GetTreatment().GetEnvelope()
		return e.handle(context.Background(), "checkout", "s", env)
	}
	if r := rollback(refs[0]); r.GetRejectReason() != healsv1.RejectReason_REJECT_REASON_INVALID_PARAMS {
		t.Fatalf("rollback of the forgotten oldest: %v", r)
	}
	if r := rollback(refs[2]); r.GetOutcome() != healsv1.Outcome_OUTCOME_ROLLED_BACK {
		t.Fatalf("rollback of the newest: %v", r)
	}

	// Past undoTTL the rest is forgotten too (the rate window has moved on).
	clock = clock.Add(undoTTL)
	if r := rollback(refs[1]); r.GetRejectReason() != healsv1.RejectReason_REJECT_REASON_INVALID_PARAMS {
		t.Fatalf("rollback after undoTTL: %v", r)
	}
	if len(e.undo) != 0 || len(rolledBack) != 1 || rolledBack[0] != 3 {
		t.Fatalf("undo entries %d, rollbacks %v", len(e.undo), rolledBack)
	}
}

// A remedy's Validate runs within the deadline: one that hangs or panics
// refuses its step and never holds the executor for later steps.
func TestAValidateThatHangsOrPanicsDoesNotHoldTheExecutor(t *testing.T) {
	key := newKey(t)
	keys, err := admission.ReadPinned(key.file)
	if err != nil {
		t.Fatal(err)
	}
	hung := make(chan struct{})
	defer close(hung)
	remedies := map[string]Remedy{
		"hangs": {Name: "hangs", Description: "x", Reversibility: ForwardOnly,
			Validate: func(map[string]any) error { <-hung; return nil },
			Apply:    func(context.Context, map[string]any) (any, error) { return nil, nil }},
		"panics": {Name: "panics", Description: "x", Reversibility: ForwardOnly,
			Validate: func(map[string]any) error { panic("bad params") },
			Apply:    func(context.Context, map[string]any) (any, error) { return nil, nil }},
		"ok": {Name: "ok", Description: "x", Reversibility: ForwardOnly,
			Apply: func(context.Context, map[string]any) (any, error) { return nil, nil }},
	}
	e := newExecutor(Config{Patient: "checkout", RemedyTimeout: 100 * time.Millisecond, Log: slog.New(slog.NewTextHandler(io.Discard, nil))}, keys, remedies)
	env := func(remedy string) *healsv1.SignedEnvelope {
		return key.treatment(t, func(s *healsv1.TreatmentStep) { s.Remedy = remedy }).GetTreatment().GetEnvelope()
	}
	results := make(chan *healsv1.TreatmentResult, 3)
	go func() {
		for _, remedy := range []string{"hangs", "panics", "ok"} {
			results <- e.handle(context.Background(), "checkout", "s", env(remedy))
		}
	}()
	want := []healsv1.RejectReason{
		healsv1.RejectReason_REJECT_REASON_INVALID_PARAMS,
		healsv1.RejectReason_REJECT_REASON_INVALID_PARAMS,
		healsv1.RejectReason_REJECT_REASON_UNSPECIFIED,
	}
	for i, w := range want {
		select {
		case r := <-results:
			if r.GetRejectReason() != w {
				t.Fatalf("step %d: %v, want %v", i, r, w)
			}
		case <-time.After(5 * time.Second):
			t.Fatalf("step %d: the executor is held by a validate", i)
		}
	}
}

// Params with a map entry that has no value, or a value with no kind, decode
// as nil: the step runs (or is refused by Validate), never a panic.
func TestParamsWithoutValuesDecodeAsNil(t *testing.T) {
	key := newKey(t)
	keys, err := admission.ReadPinned(key.file)
	if err != nil {
		t.Fatal(err)
	}
	var got map[string]any
	remedies := map[string]Remedy{"take": {Name: "take", Description: "x", Reversibility: ForwardOnly,
		Apply: func(_ context.Context, params map[string]any) (any, error) { got = params; return nil, nil }}}
	e := newExecutor(Config{Patient: "checkout", Log: slog.New(slog.NewTextHandler(io.Discard, nil))}, keys, remedies)
	env := key.treatment(t, func(s *healsv1.TreatmentStep) {
		s.Remedy = "take"
		s.Params = &structpb.Struct{Fields: map[string]*structpb.Value{
			"none":  nil,
			"empty": {},
			"list":  structpb.NewListValue(&structpb.ListValue{Values: []*structpb.Value{nil, {}}}),
			"inner": structpb.NewStructValue(&structpb.Struct{Fields: map[string]*structpb.Value{"none": nil}}),
		}}
	}).GetTreatment().GetEnvelope()
	if r := e.handle(context.Background(), "checkout", "s", env); r.GetOutcome() != healsv1.Outcome_OUTCOME_APPLIED {
		t.Fatalf("step: %v", r)
	}
	if v, ok := got["none"]; !ok || v != nil {
		t.Errorf("none: %v", got)
	}
	if v, ok := got["empty"]; !ok || v != nil {
		t.Errorf("empty: %v", got)
	}
	if l, _ := got["list"].([]any); len(l) != 2 || l[0] != nil || l[1] != nil {
		t.Errorf("list: %v", got["list"])
	}
	if m, _ := got["inner"].(map[string]any); len(m) != 1 || m["none"] != nil {
		t.Errorf("inner: %v", got["inner"])
	}
}

// The kill switch is set on the one executor a probe has: set before Start
// it is carried in, and a second Start or a reconnect never resets it.
func TestTheKillSwitchSurvivesStartAndReconnect(t *testing.T) {
	h, addr, stop := startHealer(t, "", true)
	key := newKey(t)
	p, err := New(Config{Patient: "checkout", Healer: addr, HealerKeys: []string{key.file},
		FlushEvery: 20 * time.Millisecond, MinBackoff: 20 * time.Millisecond, MaxBackoff: 200 * time.Millisecond,
		Log: slog.New(slog.NewTextHandler(io.Discard, nil))})
	if err != nil {
		t.Fatal(err)
	}
	if err := p.Remedy(Remedy{Name: "bump", Description: "x", Reversibility: ForwardOnly,
		Apply: func(context.Context, map[string]any) (any, error) { return nil, nil }}); err != nil {
		t.Fatal(err)
	}
	p.SetKillSwitch(true)
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	p.Start(ctx)
	p.Start(ctx)
	recv(t, h.hello)
	stop()
	h2, _, _ := startHealer(t, addr, true)
	recv(t, h2.hello)
	waitFor(t, func() bool { return p.Status().State == "ready" })
	h2.out <- key.treatment(t, h2.bind(nil))
	if r := recv(t, h2.results); r.GetRejectReason() != healsv1.RejectReason_REJECT_REASON_KILL_SWITCH {
		t.Fatalf("after a reconnect: %v, want kill_switch", r)
	}
}
