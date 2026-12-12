package probelink

import (
	"context"
	"errors"
	"fmt"
	"net"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	healsv1 "github.com/heals-dev/sdk-go/internal/healsv1"
	"google.golang.org/grpc"
)

// A message well under the old 4 MiB limit but over MaxRecvBytes ends the
// session: a treatment step needs a few KiB.
func TestAMessageOfAHundredKiBEndsTheSession(t *testing.T) {
	h := &hugeHealer{hellos: make(chan *healsv1.Hello, 8), size: 100 << 10}
	addr := serveHealer(t, h)
	cfg := testConfig(addr)
	cfg.MinBackoff = 20 * time.Millisecond
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go New(cfg).Run(ctx)

	<-h.hellos
	select {
	case <-h.hellos:
	case <-time.After(10 * time.Second):
		t.Fatal("a 100 KiB message didn't end the session")
	}
}

// floodStream is a session's stream whose every send brings in more
// signals, as during an error flood, and can queue a result after the first.
type floodStream struct {
	linkStream
	l      *Link
	box    *outbox
	sent   []*healsv1.ProbeMessage
	sends  int
	result *healsv1.TreatmentResult
}

func (s *floodStream) Send(m *healsv1.ProbeMessage) error {
	s.sent = append(s.sent, m)
	if s.sends++; s.sends > 10_000 {
		panic("flush never returns")
	}
	for range 5 {
		s.l.Enqueue(sig("more"))
	}
	if s.result != nil && m.GetSignals() != nil {
		queue(s.box, queued{res: s.result, done: func() {}})
		s.result = nil
	}
	return nil
}

// One flush sends at most what was buffered when it started, however fast
// signals keep coming, and a result queued meanwhile goes out between
// batches, not after the flood.
func TestAFloodOfSignalsDoesNotHoldBackResults(t *testing.T) {
	l := New(testConfig("unused"))
	for range 10 {
		l.Enqueue(sig("x"))
	}
	box := newOutbox()
	s := &floodStream{l: l, box: box, result: &healsv1.TreatmentResult{TreatmentId: "t", Outcome: healsv1.Outcome_OUTCOME_APPLIED}}
	if err := l.flush(s, 2, func() error { return l.sendResults(s, box) }); err != nil {
		t.Fatal(err)
	}
	signals := 0
	for _, m := range s.sent {
		signals += len(m.GetSignals().GetSignals())
	}
	if signals != 10 {
		t.Fatalf("one flush sent %d signals, want the 10 buffered when it started", signals)
	}
	if len(s.sent) < 2 || s.sent[1].GetTreatmentResult().GetTreatmentId() != "t" {
		t.Fatalf("the result didn't go out right after the first batch: %v", s.sent)
	}
}

// poisonHealer acknowledges nothing and ends the stream whenever a batch
// holds the signal "poison", as a healer that can't store it would.
type poisonHealer struct {
	healsv1.UnimplementedProbeLinkServer
	mu      sync.Mutex
	poison  int // sends of the poison batch
	dropped atomic.Uint64
}

func (h *poisonHealer) Connect(stream grpc.BidiStreamingServer[healsv1.ProbeMessage, healsv1.HealerMessage]) error {
	for {
		msg, err := stream.Recv()
		if err != nil {
			return nil
		}
		if hello := msg.GetHello(); hello != nil {
			w := &healsv1.Welcome{SessionId: sessionFor(hello, "p"), MaxBatchSize: 10, HeartbeatSeconds: 60, ProtocolVersion: "1.3"}
			_ = stream.Send(&healsv1.HealerMessage{Body: &healsv1.HealerMessage_Welcome{Welcome: w}})
			continue
		}
		b := msg.GetSignals()
		h.dropped.Add(b.GetDropped())
		for _, s := range b.GetSignals() {
			if s.GetId() == "poison" {
				h.mu.Lock()
				h.poison++
				h.mu.Unlock()
				return nil
			}
		}
	}
}

// A batch the healer never acknowledges, because it ends the stream on it,
// is sent MaxBatchSends times, then given up and reported as dropped.
func TestABatchTheHealerCannotTakeIsGivenUp(t *testing.T) {
	h := &poisonHealer{}
	addr := serveHealer(t, h)
	cfg := testConfig(addr)
	cfg.MinBackoff, cfg.MaxBackoff, cfg.FlushEvery = 10*time.Millisecond, 20*time.Millisecond, 10*time.Millisecond
	l := runLink(t, cfg)
	waitStatus(t, l, "ready")
	l.Enqueue(sig("poison"))

	deadline := time.Now().Add(10 * time.Second)
	for h.dropped.Load() == 0 {
		if time.Now().After(deadline) {
			h.mu.Lock()
			defer h.mu.Unlock()
			t.Fatalf("the poison batch was never given up (sent %d times)", h.poison)
		}
		time.Sleep(10 * time.Millisecond)
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.poison != MaxBatchSends || l.Stats().Pending != 0 {
		t.Fatalf("sent %d times, pending %d; want %d and 0", h.poison, l.Stats().Pending, MaxBatchSends)
	}
}

// A step that finishes after its session ended is handed to Undelivered
// (which rolls it back), and its slot is freed.
func TestAResultWhoseSessionEndedIsUndelivered(t *testing.T) {
	h := &floodHealer{n: 1, hangUp: true, results: make(chan *healsv1.TreatmentResult, 4)}
	addr := startFlood(t, h)
	release := make(chan struct{})
	var now, peak atomic.Int32
	got := make(chan *healsv1.TreatmentResult, 1)
	cfg := testConfig(addr)
	cfg.Treat = blocking(release, &now, &peak)
	cfg.Undelivered = func(rs ...*healsv1.TreatmentResult) {
		for _, r := range rs {
			got <- r
		}
	}
	l := runLink(t, cfg)

	deadline := time.Now().Add(5 * time.Second)
	for l.running() == 0 {
		if time.Now().After(deadline) {
			t.Fatal("the step never started")
		}
		time.Sleep(10 * time.Millisecond)
	}
	time.Sleep(200 * time.Millisecond) // the healer hung up
	close(release)
	select {
	case r := <-got:
		if r.GetTreatmentId() != "t0" || r.GetOutcome() != healsv1.Outcome_OUTCOME_APPLIED {
			t.Fatalf("undelivered: %v", r)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("the result of a step that outlived its session was dropped")
	}
	waitFor := time.Now().Add(5 * time.Second)
	for l.running() != 0 {
		if time.Now().After(waitFor) {
			t.Fatal("the slot was not freed")
		}
		time.Sleep(10 * time.Millisecond)
	}
}

// Results still queued when a session ends are undelivered too.
func TestQueuedResultsAreUndeliveredWhenTheSessionEnds(t *testing.T) {
	box := newOutbox()
	freed := 0
	queue(box, queued{res: &healsv1.TreatmentResult{TreatmentId: "a", Outcome: healsv1.Outcome_OUTCOME_APPLIED}, done: func() { freed++ }})
	left := box.close()
	if len(left) != 1 || left[0].res.GetTreatmentId() != "a" {
		t.Fatalf("left: %v", left)
	}
	if late := queue(box, queued{res: &healsv1.TreatmentResult{}, done: func() {}}); len(late) != 1 {
		t.Fatalf("a result after the session ended was not handed on: %v", late)
	}
	var got []*healsv1.TreatmentResult
	l := New(testConfig("unused"))
	l.cfg.Undelivered = func(rs ...*healsv1.TreatmentResult) { got = append(got, rs...) }
	l.undelivered(left[0])
	if len(got) != 1 || freed != 1 {
		t.Fatalf("undelivered %d, freed %d", len(got), freed)
	}
	// A refusal never ran: nothing to hand on.
	l.undelivered(queued{res: busy(&healsv1.SignedEnvelope{}), done: func() {}})
	if len(got) != 1 {
		t.Fatal("a refusal was handed on")
	}
}

// queue runs a step on the outbox's session that finishes at once with it.
func queue(box *outbox, it queued) []queued {
	box.start()
	return box.finish(it)
}

// A step still running when its session ends is handed on together with
// the results queued before it, once it finishes: in one call, so the
// executor rolls them back newest first.
func TestAStepRunningWhenTheSessionEndsIsHandedOnWithTheQueuedOnes(t *testing.T) {
	applied := func(id string) queued {
		return queued{res: &healsv1.TreatmentResult{TreatmentId: id, Outcome: healsv1.Outcome_OUTCOME_APPLIED}, done: func() {}}
	}
	box := newOutbox()
	queue(box, applied("a"))
	box.start() // b is running
	if left := box.close(); len(left) != 0 {
		t.Fatalf("handed on before the running step finished: %d", len(left))
	}
	var calls [][]string
	l := New(testConfig("unused"))
	l.cfg.Undelivered = func(rs ...*healsv1.TreatmentResult) {
		var ids []string
		for _, r := range rs {
			ids = append(ids, r.GetTreatmentId())
		}
		calls = append(calls, ids)
	}
	l.undelivered(box.finish(applied("b"))...)
	if len(calls) != 1 || strings.Join(calls[0], ",") != "a,b" {
		t.Fatalf("Undelivered calls: %v, want one with a, b", calls)
	}
}

// failStream fails every send.
type failStream struct{ linkStream }

func (failStream) Send(*healsv1.ProbeMessage) error { return errors.New("stream gone") }

// When a result's send fails, the results taken with it that were not sent
// go back to the outbox, ahead of those queued since, for the session's end
// to hand on as undelivered together: every slot is freed.
func TestAFailedResultSendKeepsTheRestForTheSessionEnd(t *testing.T) {
	box := newOutbox()
	for _, id := range []string{"a", "b", "c"} {
		queue(box, queued{res: &healsv1.TreatmentResult{TreatmentId: id, Outcome: healsv1.Outcome_OUTCOME_APPLIED}, done: func() {}})
	}
	l := New(testConfig("unused"))
	if err := l.sendResults(failStream{}, box); err == nil {
		t.Fatal("a failed send was not an error")
	}
	queue(box, queued{res: &healsv1.TreatmentResult{TreatmentId: "d", Outcome: healsv1.Outcome_OUTCOME_APPLIED}, done: func() {}})
	var ids []string
	for _, it := range box.close() {
		ids = append(ids, it.res.GetTreatmentId())
	}
	if strings.Join(ids, ",") != "b,c,d" {
		t.Fatalf("left for the session end: %v, want b, c, d", ids)
	}
}

// slowHealer welcomes the probe without acks, answers heartbeats, and takes
// each batch slowly, recording the order of what it reads.
type slowHealer struct {
	healsv1.UnimplementedProbeLinkServer
	mu   sync.Mutex
	seen []string
}

func (h *slowHealer) Connect(stream grpc.BidiStreamingServer[healsv1.ProbeMessage, healsv1.HealerMessage]) error {
	for {
		msg, err := stream.Recv()
		if err != nil {
			return nil
		}
		switch {
		case msg.GetHello() != nil:
			w := &healsv1.Welcome{SessionId: sessionFor(msg.GetHello(), "s-slow"), MaxBatchSize: 1, HeartbeatSeconds: 1}
			if err := stream.Send(&healsv1.HealerMessage{Body: &healsv1.HealerMessage_Welcome{Welcome: w}}); err != nil {
				return err
			}
		case msg.GetHeartbeat() != nil:
			h.record("heartbeat")
			if err := stream.Send(&healsv1.HealerMessage{Body: &healsv1.HealerMessage_Heartbeat{Heartbeat: &healsv1.Heartbeat{}}}); err != nil {
				return err
			}
		case msg.GetSignals() != nil:
			h.record("batch")
			time.Sleep(150 * time.Millisecond)
		}
	}
}

func (h *slowHealer) record(s string) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.seen = append(h.seen, s)
}

// A flush that takes longer than the heartbeat interval (a healer that reads
// slowly) sends a heartbeat between its batches when one is due, not after
// the last.
func TestALongFlushDoesNotHoldBackHeartbeats(t *testing.T) {
	h := &slowHealer{}
	lis, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	srv := grpc.NewServer(grpc.InitialWindowSize(1<<16), grpc.InitialConnWindowSize(1<<16))
	healsv1.RegisterProbeLinkServer(srv, h)
	go func() { _ = srv.Serve(lis) }()
	t.Cleanup(srv.Stop)

	const n = 20 // about 3 s for the healer to read, at 150 ms a batch
	l := New(testConfig(lis.Addr().String()))
	for i := range n {
		l.Enqueue(&healsv1.Signal{Id: fmt.Sprint(i), Patient: "checkout", Subject: strings.Repeat("x", 50<<10)})
	}
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	go l.Run(ctx)

	deadline := time.Now().Add(30 * time.Second)
	for {
		h.mu.Lock()
		seen := append([]string(nil), h.seen...)
		h.mu.Unlock()
		batches := 0
		for _, s := range seen {
			if s == "heartbeat" {
				if batches == n {
					t.Fatalf("the first heartbeat came after all %d batches", n)
				}
				return
			}
			batches++
		}
		if time.Now().After(deadline) {
			t.Fatalf("no heartbeat: %v", seen)
		}
		time.Sleep(20 * time.Millisecond)
	}
}
