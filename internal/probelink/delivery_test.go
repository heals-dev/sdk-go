package probelink

import (
	"context"
	"errors"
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
		s.box.put(queued{res: s.result, done: func() {}})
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
	box.put(queued{res: &healsv1.TreatmentResult{TreatmentId: "a", Outcome: healsv1.Outcome_OUTCOME_APPLIED}, done: func() { freed++ }})
	left := box.close()
	if len(left) != 1 || left[0].res.GetTreatmentId() != "a" {
		t.Fatalf("left: %v", left)
	}
	if box.put(queued{res: &healsv1.TreatmentResult{}, done: func() {}}) {
		t.Fatal("a closed outbox took a result")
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

// failStream fails every send.
type failStream struct{ linkStream }

func (failStream) Send(*healsv1.ProbeMessage) error { return errors.New("stream gone") }

// When a result's send fails, the results taken with it that were not sent
// yet are handed on as undelivered, so every slot is freed.
func TestAFailedResultSendHandsOnTheRest(t *testing.T) {
	l := New(testConfig("unused"))
	var mu sync.Mutex
	var got []string
	l.cfg.Undelivered = func(rs ...*healsv1.TreatmentResult) {
		mu.Lock()
		defer mu.Unlock()
		for _, r := range rs {
			got = append(got, r.GetTreatmentId())
		}
	}
	box := newOutbox()
	var freed atomic.Int32
	for _, id := range []string{"a", "b", "c"} {
		box.put(queued{res: &healsv1.TreatmentResult{TreatmentId: id, Outcome: healsv1.Outcome_OUTCOME_APPLIED}, done: func() { freed.Add(1) }})
	}
	if err := l.sendResults(failStream{}, box); err == nil {
		t.Fatal("a failed send was not an error")
	}
	deadline := time.Now().Add(5 * time.Second)
	for freed.Load() != 3 {
		if time.Now().After(deadline) {
			t.Fatalf("freed %d of 3 slots", freed.Load())
		}
		time.Sleep(10 * time.Millisecond)
	}
	mu.Lock()
	defer mu.Unlock()
	if len(got) != 2 {
		t.Fatalf("undelivered %v, want b and c", got)
	}
}
