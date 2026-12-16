package probelink

import (
	"context"
	"fmt"
	"net"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	healsv1 "github.com/heals-dev/sdk-go/internal/healsv1"
	"google.golang.org/grpc"
	"google.golang.org/protobuf/proto"
)

// treatHealer welcomes the probe, sends one treatment, and reports the Hello
// and the result it gets back.
type treatHealer struct {
	healsv1.UnimplementedProbeLinkServer
	hello  chan *healsv1.Hello
	result chan *healsv1.TreatmentResult
}

func (h *treatHealer) Connect(stream grpc.BidiStreamingServer[healsv1.ProbeMessage, healsv1.HealerMessage]) error {
	for {
		msg, err := stream.Recv()
		if err != nil {
			return nil
		}
		if hello := msg.GetHello(); hello != nil {
			h.hello <- hello
			w := &healsv1.Welcome{SessionId: sessionFor(hello, "s-t"), MaxBatchSize: 10, HeartbeatSeconds: 60, ProtocolVersion: "1.2"}
			_ = stream.Send(&healsv1.HealerMessage{Body: &healsv1.HealerMessage_Welcome{Welcome: w}})
			req := &healsv1.TreatmentRequest{Envelope: &healsv1.SignedEnvelope{KeyId: "k"}}
			_ = stream.Send(&healsv1.HealerMessage{Body: &healsv1.HealerMessage_Treatment{Treatment: req}})
		}
		if r := msg.GetTreatmentResult(); r != nil {
			h.result <- r
		}
	}
}

func TestTreatmentsRunAndResultsGoBack(t *testing.T) {
	lis, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	h := &treatHealer{hello: make(chan *healsv1.Hello, 2), result: make(chan *healsv1.TreatmentResult, 2)}
	srv := grpc.NewServer()
	healsv1.RegisterProbeLinkServer(srv, h)
	go func() { _ = srv.Serve(lis) }()
	t.Cleanup(srv.Stop)

	cfg := testConfig(lis.Addr().String())
	cfg.Remedies = []*healsv1.RemedyDescriptor{{Name: "rollback_rollout", Level: 2}}
	cfg.Treat = func(_ context.Context, patient, session string, env *healsv1.SignedEnvelope) *healsv1.TreatmentResult {
		return &healsv1.TreatmentResult{TreatmentId: patient + "/" + session + "/" + env.GetKeyId(), Outcome: healsv1.Outcome_OUTCOME_APPLIED}
	}
	runLink(t, cfg)

	select {
	case hello := <-h.hello:
		if len(hello.GetRemedies()) != 1 || hello.GetRemedies()[0].GetName() != "rollback_rollout" {
			t.Fatalf("Hello remedies: %v", hello.GetRemedies())
		}
	case <-time.After(5 * time.Second):
		t.Fatal("no Hello")
	}
	select {
	case r := <-h.result:
		// The executor learns the session the step arrived on (Welcome's).
		if !strings.HasPrefix(r.GetTreatmentId(), "checkout/") || !strings.HasSuffix(r.GetTreatmentId(), ".s-t/k") || r.GetOutcome() != healsv1.Outcome_OUTCOME_APPLIED {
			t.Fatalf("result: %v", r)
		}
		// The link labels it with that session too.
		if !strings.HasSuffix(r.GetSessionId(), ".s-t") || !strings.Contains(r.GetTreatmentId(), r.GetSessionId()) {
			t.Fatalf("result session: %q", r.GetSessionId())
		}
	case <-time.After(5 * time.Second):
		t.Fatal("no treatment result")
	}
}

func TestWithoutAnExecutorTreatmentsAreRefused(t *testing.T) {
	l := New(testConfig("unused"))
	if r := l.treat(context.Background(), "s", &healsv1.SignedEnvelope{}); r.GetOutcome() != healsv1.Outcome_OUTCOME_REJECTED {
		t.Fatalf("got %v", r)
	}
}

// keepHealer speaks the protocol version it is given. With treat it sends
// one treatment step (t-1, step 2) after Welcome; with ack it acknowledges
// every result (ResultAck) and every batch, and answers heartbeats. It
// records the Hello's session and every message after it, in order.
type keepHealer struct {
	healsv1.UnimplementedProbeLinkServer
	version    string
	treat, ack bool
	session    chan string
	got        chan *healsv1.ProbeMessage
}

func (h *keepHealer) Connect(stream grpc.BidiStreamingServer[healsv1.ProbeMessage, healsv1.HealerMessage]) error {
	for {
		msg, err := stream.Recv()
		if err != nil {
			return nil
		}
		if hello := msg.GetHello(); hello != nil {
			sid := sessionFor(hello, "s-k")
			h.session <- sid
			w := &healsv1.Welcome{SessionId: sid, MaxBatchSize: 10, HeartbeatSeconds: 60, ProtocolVersion: h.version}
			_ = stream.Send(&healsv1.HealerMessage{Body: &healsv1.HealerMessage_Welcome{Welcome: w}})
			if h.treat {
				payload, _ := proto.Marshal(&healsv1.TreatmentStep{TreatmentId: "t-1", StepIndex: 2, SessionId: sid})
				req := &healsv1.TreatmentRequest{Envelope: &healsv1.SignedEnvelope{Payload: payload}}
				_ = stream.Send(&healsv1.HealerMessage{Body: &healsv1.HealerMessage_Treatment{Treatment: req}})
			}
			continue
		}
		h.got <- msg
		if !h.ack {
			continue
		}
		if r := msg.GetTreatmentResult(); r != nil {
			a := &healsv1.ResultAck{TreatmentId: r.GetTreatmentId(), StepIndex: r.GetStepIndex()}
			_ = stream.Send(&healsv1.HealerMessage{Body: &healsv1.HealerMessage_ResultAck{ResultAck: a}})
		}
		if b := msg.GetSignals(); b != nil && b.GetBatchId() != 0 {
			_ = stream.Send(&healsv1.HealerMessage{Body: &healsv1.HealerMessage_BatchAck{BatchAck: &healsv1.BatchAck{BatchId: b.GetBatchId()}}})
		}
	}
}

func startKeepHealer(t *testing.T, addr, version string, treat, ack bool) (*keepHealer, string, func()) {
	t.Helper()
	if addr == "" {
		addr = "127.0.0.1:0"
	}
	lis, err := net.Listen("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	h := &keepHealer{version: version, treat: treat, ack: ack, session: make(chan string, 10), got: make(chan *healsv1.ProbeMessage, 100)}
	srv := grpc.NewServer()
	healsv1.RegisterProbeLinkServer(srv, h)
	go func() { _ = srv.Serve(lis) }()
	var once sync.Once
	stop := func() { once.Do(srv.Stop) }
	t.Cleanup(stop)
	return h, lis.Addr().String(), stop
}

// stepResult answers a step APPLIED, with the step's ids.
func stepResult(env *healsv1.SignedEnvelope) *healsv1.TreatmentResult {
	id, index := Label(env.GetPayload())
	return &healsv1.TreatmentResult{TreatmentId: id, StepIndex: index, Outcome: healsv1.Outcome_OUTCOME_APPLIED, UndoRef: "u"}
}

func nextSession(t *testing.T, h *keepHealer) string {
	t.Helper()
	select {
	case s := <-h.session:
		return s
	case <-time.After(5 * time.Second):
		t.Fatal("no Hello")
		return ""
	}
}

// nextMsg is the next message the healer got that want accepts.
func nextMsg(t *testing.T, h *keepHealer, want func(*healsv1.ProbeMessage) bool) *healsv1.ProbeMessage {
	t.Helper()
	deadline := time.After(5 * time.Second)
	for {
		select {
		case m := <-h.got:
			if want(m) {
				return m
			}
		case <-deadline:
			t.Fatal("timed out waiting for a message")
			return nil
		}
	}
}

func isResult(m *healsv1.ProbeMessage) bool     { return m.GetTreatmentResult() != nil }
func notHeartbeat(m *healsv1.ProbeMessage) bool { return m.GetHeartbeat() == nil }

func waitUnacked(t *testing.T, l *Link, n int) {
	t.Helper()
	for i := 0; i < 250; i++ {
		if l.Stats().Unacked == n {
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatalf("unacked results never became %d (is %d)", n, l.Stats().Unacked)
}

// With a 1.4 healer a result is kept until its ResultAck: one the healer
// doesn't acknowledge is sent again after the reconnect, right after Welcome
// and before the pending batches, unchanged, naming the old session; once
// acknowledged it is forgotten. It is never handed to Undelivered.
func TestAnUnacknowledgedResultIsResentAfterReconnectBeforeBatches(t *testing.T) {
	h1, addr, stop := startKeepHealer(t, "", "1.4", true, false)
	var undelivered atomic.Int32
	cfg := testConfig(addr)
	cfg.Treat = func(_ context.Context, _, _ string, env *healsv1.SignedEnvelope) *healsv1.TreatmentResult {
		return stepResult(env)
	}
	cfg.Undelivered = func(rs ...*healsv1.TreatmentResult) { undelivered.Add(int32(len(rs))) }
	l := runLink(t, cfg)
	old := nextSession(t, h1)
	r := nextMsg(t, h1, isResult).GetTreatmentResult()
	if r.GetSessionId() != old || r.GetTreatmentId() != "t-1" || r.GetStepIndex() != 2 {
		t.Fatalf("result: %v (session %q)", r, old)
	}
	waitUnacked(t, l, 1)
	l.Enqueue(sig("waiting"))
	nextMsg(t, h1, isBatch)
	waitPending(t, l, 1)

	stop()
	waitStatus(t, l, "disconnected")
	h2, _, _ := startKeepHealer(t, addr, "1.4", false, true)
	if s := nextSession(t, h2); s == old {
		t.Fatal("same session after reconnect")
	}
	first := nextMsg(t, h2, notHeartbeat)
	again := first.GetTreatmentResult()
	if again == nil {
		t.Fatalf("first message after Welcome: %v, want the kept result", first)
	}
	if !proto.Equal(again, r) {
		t.Fatalf("resent %v, want %v unchanged", again, r)
	}
	if b := nextMsg(t, h2, notHeartbeat); b.GetSignals() == nil {
		t.Fatalf("after the result: %v, want the pending batch", b)
	}
	waitUnacked(t, l, 0)
	waitPending(t, l, 0)
	if n := undelivered.Load(); n != 0 {
		t.Fatalf("%d results handed to Undelivered", n)
	}
}

// A result kept is not sent twice on the session it was sent on.
func TestAKeptResultIsSentOnceASession(t *testing.T) {
	h, addr, _ := startKeepHealer(t, "", "1.4", true, false)
	cfg := testConfig(addr)
	cfg.Treat = func(_ context.Context, _, _ string, env *healsv1.SignedEnvelope) *healsv1.TreatmentResult {
		return stepResult(env)
	}
	l := runLink(t, cfg)
	nextSession(t, h)
	nextMsg(t, h, isResult)
	// Another result kept wakes the main loop: only the new one goes out.
	l.keepResult(&healsv1.TreatmentResult{TreatmentId: "t-2", Outcome: healsv1.Outcome_OUTCOME_APPLIED})
	if r := nextMsg(t, h, isResult).GetTreatmentResult(); r.GetTreatmentId() != "t-2" {
		t.Fatalf("sent %v, want only t-2", r)
	}
	deadline := time.After(200 * time.Millisecond)
	for done := false; !done; {
		select {
		case m := <-h.got:
			if m.GetTreatmentResult() != nil {
				t.Fatalf("sent again: %v", m)
			}
		case <-deadline:
			done = true
		}
	}
	waitUnacked(t, l, 2)
}

// A step that finishes while the link is down, its session gone, is kept
// (not handed to Undelivered) and sent after the reconnect, naming the
// session it arrived on; its slot is freed.
func TestAResultFinishedWhileDisconnectedIsSentAfterReconnect(t *testing.T) {
	h1, addr, stop := startKeepHealer(t, "", "1.4", true, false)
	release := make(chan struct{})
	started := make(chan struct{}, 1)
	var undelivered atomic.Int32
	cfg := testConfig(addr)
	cfg.Treat = func(_ context.Context, _, _ string, env *healsv1.SignedEnvelope) *healsv1.TreatmentResult {
		started <- struct{}{}
		<-release
		return stepResult(env)
	}
	cfg.Undelivered = func(rs ...*healsv1.TreatmentResult) { undelivered.Add(int32(len(rs))) }
	l := runLink(t, cfg)
	old := nextSession(t, h1)
	<-started
	stop()
	waitStatus(t, l, "disconnected")
	close(release)
	waitUnacked(t, l, 1)
	for l.running() != 0 {
		time.Sleep(10 * time.Millisecond)
	}

	h2, _, _ := startKeepHealer(t, addr, "1.4", false, true)
	nextSession(t, h2)
	r := nextMsg(t, h2, isResult).GetTreatmentResult()
	if r.GetSessionId() != old || r.GetTreatmentId() != "t-1" || r.GetOutcome() != healsv1.Outcome_OUTCOME_APPLIED {
		t.Fatalf("result: %v, want t-1 APPLIED on %q", r, old)
	}
	waitUnacked(t, l, 0)
	if n := undelivered.Load(); n != 0 {
		t.Fatalf("%d results handed to Undelivered", n)
	}
}

// With a healer before 1.4 nothing is kept: results carry their session and
// go out once, and one that finishes while the link is down is undelivered,
// as before.
func TestNothingIsKeptWithAnOlderHealer(t *testing.T) {
	h1, addr, stop := startKeepHealer(t, "", "1.3", true, false)
	release := make(chan struct{})
	var n atomic.Int32
	got := make(chan *healsv1.TreatmentResult, 4)
	cfg := testConfig(addr)
	cfg.Treat = func(_ context.Context, _, _ string, env *healsv1.SignedEnvelope) *healsv1.TreatmentResult {
		if n.Add(1) > 1 {
			<-release
		}
		return stepResult(env)
	}
	cfg.Undelivered = func(rs ...*healsv1.TreatmentResult) {
		for _, r := range rs {
			got <- r
		}
	}
	l := runLink(t, cfg)
	old := nextSession(t, h1)
	if r := nextMsg(t, h1, isResult).GetTreatmentResult(); r.GetSessionId() != old {
		t.Fatalf("result session %q, want %q", r.GetSessionId(), old)
	}
	if l.Stats().Unacked != 0 {
		t.Fatal("kept a result for a 1.3 healer")
	}
	// A second session's step finishes after it ended: undelivered.
	stop()
	waitStatus(t, l, "disconnected")
	h2, _, stop2 := startKeepHealer(t, addr, "1.3", true, false)
	second := nextSession(t, h2)
	for n.Load() < 2 {
		time.Sleep(10 * time.Millisecond)
	}
	stop2()
	waitStatus(t, l, "disconnected")
	close(release)
	select {
	case r := <-got:
		if r.GetSessionId() != second {
			t.Fatalf("undelivered %v, want on %q", r, second)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("not handed to Undelivered")
	}
	if l.Stats().Unacked != 0 {
		t.Fatal("kept a result for a 1.3 healer")
	}
}

// resultSink records the results sent on it.
type resultSink struct {
	linkStream
	results []*healsv1.TreatmentResult
}

func (s *resultSink) Send(m *healsv1.ProbeMessage) error {
	if r := m.GetTreatmentResult(); r != nil {
		s.results = append(s.results, r)
	}
	return nil
}

// Kept results are bounded: at most MaxUnackedResults (the oldest given up)
// and none older than MaxUnackedResultAge, checked when one is kept and
// before a resend. An ack forgets its result. One given up that was never
// sent is handed to Undelivered.
func TestKeptResultsAreBounded(t *testing.T) {
	gone := make(chan *healsv1.TreatmentResult, 100)
	cfg := testConfig("127.0.0.1:1")
	cfg.Undelivered = func(rs ...*healsv1.TreatmentResult) {
		for _, r := range rs {
			gone <- r
		}
	}
	l := New(cfg)
	l.keepResults = true
	clock := time.Unix(1_000_000, 0)
	l.now = func() time.Time { return clock }
	applied := func(id string) *healsv1.TreatmentResult {
		return &healsv1.TreatmentResult{TreatmentId: id, SessionId: "old", Outcome: healsv1.Outcome_OUTCOME_APPLIED}
	}
	for i := range MaxUnackedResults + 4 {
		l.keepResult(applied(fmt.Sprintf("t-%d", i)))
		clock = clock.Add(time.Second)
	}
	if n := l.Stats().Unacked; n != MaxUnackedResults {
		t.Fatalf("kept %d, want %d", n, MaxUnackedResults)
	}
	// Each given up is handed on in its own call, so in any order.
	handed := map[string]bool{}
	for range 4 {
		select {
		case r := <-gone:
			handed[r.GetTreatmentId()] = true
		case <-time.After(2 * time.Second):
			t.Fatal("a result given up unsent was not handed to Undelivered")
		}
	}
	if !handed["t-0"] || !handed["t-1"] || !handed["t-2"] || !handed["t-3"] {
		t.Fatalf("handed to Undelivered: %v, want t-0 to t-3", handed)
	}
	s := &resultSink{}
	if err := l.sendUnacked(s, "new"); err != nil {
		t.Fatal(err)
	}
	if len(s.results) != MaxUnackedResults || s.results[0].GetTreatmentId() != "t-4" || s.results[MaxUnackedResults-1].GetTreatmentId() != fmt.Sprintf("t-%d", MaxUnackedResults+3) {
		t.Fatalf("sent %d, first %v", len(s.results), s.results[0])
	}
	l.resultAck(&healsv1.ResultAck{TreatmentId: "t-4"})
	if n := l.Stats().Unacked; n != MaxUnackedResults-1 {
		t.Fatalf("after an ack: %d kept", n)
	}

	// Past the age the old ones are given up before a resend: they were
	// sent, so they are only logged, not handed to Undelivered.
	clock = clock.Add(MaxUnackedResultAge - 5*time.Second)
	s = &resultSink{}
	_ = l.sendUnacked(s, "newer")
	// Kept at 5 s to 19 s, now 10 min 15 s: t-5 to t-14 are past the age.
	if len(s.results) != 5 || s.results[0].GetTreatmentId() != "t-15" {
		t.Fatalf("sent %d after aging, first %v", len(s.results), s.results)
	}
	// ...and when another is kept.
	clock = clock.Add(MaxUnackedResultAge)
	l.keepResult(applied("fresh"))
	if n := l.Stats().Unacked; n != 1 {
		t.Fatalf("kept %d after aging, want only the fresh one", n)
	}
	select {
	case r := <-gone:
		t.Fatalf("a result sent was handed to Undelivered: %v", r)
	case <-time.After(100 * time.Millisecond):
	}
}

// Past MaxUnackedResults a kept refusal is given up before a step that ran.
func TestKeptRefusalsGoFirst(t *testing.T) {
	l := New(testConfig("127.0.0.1:1"))
	l.keepResults = true
	l.keepResult(&healsv1.TreatmentResult{TreatmentId: "ran", Outcome: healsv1.Outcome_OUTCOME_APPLIED})
	for range MaxUnackedResults + 3 {
		l.keepResult(busy(&healsv1.SignedEnvelope{}))
	}
	if n := l.Stats().Unacked; n != MaxUnackedResults || l.unacked[0].res.GetTreatmentId() != "ran" {
		t.Fatalf("kept %d, oldest %v", n, l.unacked[0].res)
	}
}

// A refusal carries the session too, and is kept like any result.
func TestARefusalCarriesItsSession(t *testing.T) {
	l := New(testConfig("unused"))
	box := newOutbox()
	for range MaxTreatments {
		l.slots <- struct{}{}
	}
	payload, _ := proto.Marshal(&healsv1.TreatmentStep{TreatmentId: "t", StepIndex: 1})
	l.dispatch(context.Background(), "s-x", &healsv1.SignedEnvelope{Payload: payload}, box)
	if items := box.take(); len(items) != 1 || items[0].res.GetSessionId() != "s-x" || items[0].res.GetRejectReason() != healsv1.RejectReason_REJECT_REASON_RATE_LIMITED {
		t.Fatalf("refusal: %v", items)
	}
	l.keepResults = true
	l.dispatch(context.Background(), "s-y", &healsv1.SignedEnvelope{Payload: payload}, box)
	if l.Stats().Unacked != 1 || l.unacked[0].res.GetSessionId() != "s-y" || len(box.take()) != 0 {
		t.Fatalf("kept: %v", l.unacked)
	}
}

func TestAtLeast(t *testing.T) {
	for v, want := range map[string]bool{"": false, "1.3": false, "1.4": true, "1.10": true, "2.0": true, "1": false, "x.4": false, "1.4.1": true, "0.9": false} {
		if got := atLeast(v, 1, 4); got != want {
			t.Errorf("atLeast(%q): %v, want %v", v, got, want)
		}
	}
}
