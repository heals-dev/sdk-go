package probelink

import (
	"context"
	"fmt"
	"log/slog"
	"net"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	healsv1 "github.com/heals-dev/sdk-go/internal/healsv1"
	"google.golang.org/grpc"
)

// ackHealer speaks protocol 1.2: it announces its version in Welcome and, by
// mode, acknowledges every batch ("ack"), none ("silent"), or asks once for a
// retry ("retry").
type ackHealer struct {
	healsv1.UnimplementedProbeLinkServer
	mode    atomic.Value
	retried atomic.Bool
	hellos  atomic.Int32
	got     chan *healsv1.SignalBatch
}

func (h *ackHealer) Connect(stream grpc.BidiStreamingServer[healsv1.ProbeMessage, healsv1.HealerMessage]) error {
	for {
		msg, err := stream.Recv()
		if err != nil {
			return nil
		}
		if msg.GetHello() != nil {
			h.hellos.Add(1)
			w := &healsv1.Welcome{SessionId: sessionFor(msg.GetHello(), "s-a"), MaxBatchSize: 1, HeartbeatSeconds: 1, ProtocolVersion: "1.2"}
			if err := stream.Send(&healsv1.HealerMessage{Body: &healsv1.HealerMessage_Welcome{Welcome: w}}); err != nil {
				return err
			}
			continue
		}
		b := msg.GetSignals()
		if b == nil {
			continue
		}
		h.got <- b
		mode := h.mode.Load().(string)
		if mode == "silent" {
			continue
		}
		retry := mode == "retry" && h.retried.CompareAndSwap(false, true)
		ack := &healsv1.BatchAck{BatchId: b.GetBatchId(), Accepted: uint32(len(b.GetSignals())), Retry: retry}
		if err := stream.Send(&healsv1.HealerMessage{Body: &healsv1.HealerMessage_BatchAck{BatchAck: ack}}); err != nil {
			return err
		}
	}
}

func startAckHealer(t *testing.T, addr, mode string) (*ackHealer, string, func()) {
	t.Helper()
	if addr == "" {
		addr = "127.0.0.1:0"
	}
	lis, err := net.Listen("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	h := &ackHealer{got: make(chan *healsv1.SignalBatch, 100)}
	h.mode.Store(mode)
	srv := grpc.NewServer()
	healsv1.RegisterProbeLinkServer(srv, h)
	go func() { _ = srv.Serve(lis) }()
	var once sync.Once
	stop := func() { once.Do(srv.Stop) }
	t.Cleanup(stop)
	return h, lis.Addr().String(), stop
}

func nextBatch(t *testing.T, h *ackHealer) *healsv1.SignalBatch {
	t.Helper()
	select {
	case b := <-h.got:
		return b
	case <-time.After(5 * time.Second):
		t.Fatal("no batch")
		return nil
	}
}

func waitPending(t *testing.T, l *Link, n int) {
	t.Helper()
	for i := 0; i < 250; i++ {
		if l.Stats().Pending == n {
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatalf("pending never became %d (is %d)", n, l.Stats().Pending)
}

func runLink(t *testing.T, cfg Config) *Link {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	l := New(cfg)
	go l.Run(ctx)
	return l
}

func TestBatchesCarryIdsAndAreAcknowledged(t *testing.T) {
	h, addr, _ := startAckHealer(t, "", "ack")
	l := runLink(t, testConfig(addr))
	waitStatus(t, l, "ready")

	l.Enqueue(sig("a"))
	l.Enqueue(sig("b"))
	if b := nextBatch(t, h); b.GetBatchId() != 1 {
		t.Fatalf("first batch id %d", b.GetBatchId())
	}
	if b := nextBatch(t, h); b.GetBatchId() != 2 {
		t.Fatalf("second batch id %d", b.GetBatchId())
	}
	waitPending(t, l, 0)
}

func TestUnacknowledgedBatchIsResentAfterReconnect(t *testing.T) {
	h, addr, stop := startAckHealer(t, "", "silent")
	l := runLink(t, testConfig(addr))
	waitStatus(t, l, "ready")

	l.Enqueue(sig("kept"))
	first := nextBatch(t, h)
	waitPending(t, l, 1)
	if l.Stats().Buffered != 0 {
		t.Fatal("the batch should have left the buffer")
	}

	stop()
	waitStatus(t, l, "disconnected")
	h2, _, _ := startAckHealer(t, addr, "ack")

	again := nextBatch(t, h2)
	if again.GetBatchId() != first.GetBatchId() || again.GetSignals()[0].GetId() != "kept" {
		t.Fatalf("resent batch %d %v, want %d with the same signal", again.GetBatchId(), again.GetSignals(), first.GetBatchId())
	}
	waitPending(t, l, 0)
}

func TestRetryAckResendsAtNextHeartbeat(t *testing.T) {
	h, addr, _ := startAckHealer(t, "", "retry")
	l := runLink(t, testConfig(addr))
	waitStatus(t, l, "ready")

	l.Enqueue(sig("r"))
	a, b := nextBatch(t, h), nextBatch(t, h)
	if a.GetBatchId() != 1 || b.GetBatchId() != 1 {
		t.Fatalf("want batch 1 twice, got %d and %d", a.GetBatchId(), b.GetBatchId())
	}
	waitPending(t, l, 0)
}

// While MaxPending batches wait for an ack no new batch is sent: signals
// wait in the buffer, and no pending batch is given up for a newer one.
func TestPendingIsBoundedAndSignalsWaitInTheBuffer(t *testing.T) {
	h, addr, _ := startAckHealer(t, "", "silent")
	cfg := testConfig(addr)
	cfg.MaxPending = 2
	l := runLink(t, cfg)
	waitStatus(t, l, "ready")

	for _, id := range []string{"1", "2"} {
		l.Enqueue(sig(id))
		nextBatch(t, h)
	}
	waitPending(t, l, 2)
	l.Enqueue(sig("3"))
	select {
	case b := <-h.got:
		t.Fatalf("batch %d sent while pending was full", b.GetBatchId())
	case <-time.After(400 * time.Millisecond):
	}
	if st := l.Stats(); st.Pending != 2 || st.Buffered != 1 || st.Dropped != 0 {
		t.Fatalf("stats %+v", st)
	}
}

// While the healer doesn't acknowledge, a flood of one signal fills the
// buffer, not pending: another incident's batch still waits for its ack
// after any number of flushes, and the buffered signals go once acks make
// room.
func TestAFloodCantPushABatchOutOfPending(t *testing.T) {
	cfg := testConfig("unused")
	cfg.MaxPending, cfg.MaxBuffer = 4, 10
	l := New(cfg)
	l.cfg.Log = quiet()
	l.acks = true
	none := func() error { return nil }
	s := &sink{}
	l.Enqueue(printed("critical", "fp-critical"))
	if err := l.flush(s, 500, none); err != nil {
		t.Fatal(err)
	}
	for i := range 200 {
		l.Enqueue(printed(fmt.Sprint("noise-", i), "fp-noise"))
		if err := l.flush(s, 500, none); err != nil {
			t.Fatal(err)
		}
	}
	l.mu.Lock()
	_, kept := l.pending[1]
	n := len(l.pending)
	l.mu.Unlock()
	if !kept || n != 4 || l.Stats().Buffered != 10 {
		t.Fatalf("batch 1 kept %v, pending %d, stats %+v", kept, n, l.Stats())
	}
	l.ack(&healsv1.BatchAck{BatchId: 1})
	if err := l.flush(s, 500, none); err != nil {
		t.Fatal(err)
	}
	if st := l.Stats(); st.Pending != 4 || st.Buffered != 0 {
		t.Fatalf("after an ack: %+v", st)
	}
}

func TestOldHealerGetsNoIdsAndNothingIsKept(t *testing.T) {
	f, addr, _ := startHealer(t, "", false)
	l := runLink(t, testConfig(addr))
	waitStatus(t, l, "ready")

	l.Enqueue(sig("x"))
	b := next(t, f, isBatch).GetSignals()
	if b.GetBatchId() != 0 || l.Stats().Pending != 0 {
		t.Fatalf("batch id %d, pending %d; want 0 and 0", b.GetBatchId(), l.Stats().Pending)
	}
}

// reporting is a log handler that reports each record as a signal, as an
// application might.
type reporting struct{ l *Link }

func (r *reporting) Enabled(context.Context, slog.Level) bool { return true }
func (r *reporting) WithAttrs([]slog.Attr) slog.Handler       { return r }
func (r *reporting) WithGroup(string) slog.Handler            { return r }
func (r *reporting) Handle(_ context.Context, rec slog.Record) error {
	r.l.Enqueue(sig("log: " + rec.Message))
	return nil
}

// Giving up a batch logs after the link's lock is released: a log handler
// that reports signals doesn't deadlock the link.
func TestGivingUpABatchLogsOutsideTheLock(t *testing.T) {
	cfg := testConfig("unused")
	cfg.MaxPending = 1
	l := New(cfg)
	l.cfg.Log = slog.New(&reporting{l})
	l.acks = true
	done := make(chan struct{})
	go func() {
		defer close(done)
		l.keep(&healsv1.SignalBatch{Signals: []*healsv1.Signal{sig("a")}})
		l.keep(&healsv1.SignalBatch{Signals: []*healsv1.Signal{sig("b")}})
		for range MaxBatchSends {
			l.resendPending(failStream{})
		}
	}()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("giving up a batch deadlocked on a log handler that reports signals")
	}
	if l.Stats().Buffered < 2 {
		t.Fatalf("the log lines weren't reported: %+v", l.Stats())
	}
}

// sink records what is sent.
type sink struct {
	linkStream
	sent []*healsv1.SignalBatch
}

func (s *sink) Send(m *healsv1.ProbeMessage) error {
	s.sent = append(s.sent, m.GetSignals())
	return nil
}

// After each reconnect only the oldest pending batch is sent, and uses up a
// send: the batches behind one the healer can't take are neither sent nor
// given up with it. Once it is given up, the next is the oldest.
func TestOnlyTheOldestBatchIsSentOnReconnect(t *testing.T) {
	l := New(testConfig("unused"))
	l.cfg.Log = quiet()
	l.acks = true
	for _, id := range []string{"a", "b", "c"} {
		l.keep(&healsv1.SignalBatch{Signals: []*healsv1.Signal{sig(id)}})
	}
	for i := range MaxBatchSends {
		s := &sink{}
		if err := l.resendPending(s); err != nil {
			t.Fatal(err)
		}
		want := uint64(1)
		if i == MaxBatchSends-1 { // batch 1 has had its sends
			want = 2
		}
		if len(s.sent) != 1 || s.sent[0].GetBatchId() != want {
			t.Fatalf("reconnect %d sent %v, want batch %d alone", i, s.sent, want)
		}
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if _, ok := l.pending[1]; ok {
		t.Fatal("the oldest batch was never given up")
	}
	if len(l.pending) != 2 || l.sends[2] != 2 || l.sends[3] != 1 {
		t.Fatalf("pending %d, sends %v", len(l.pending), l.sends)
	}
}

// The batches held behind the oldest go once it is acknowledged, each send
// counted, so no batch is sent more than MaxBatchSends times.
func TestHeldBatchesGoOnceTheOldestIsAcknowledged(t *testing.T) {
	l := New(testConfig("unused"))
	l.cfg.Log = quiet()
	l.acks = true
	for _, id := range []string{"a", "b", "c"} {
		l.keep(&healsv1.SignalBatch{Signals: []*healsv1.Signal{sig(id)}})
	}
	if err := l.resendPending(&sink{}); err != nil {
		t.Fatal(err)
	}
	s := &sink{}
	if err := l.resendRetries(s, func() error { return nil }); err != nil || len(s.sent) != 0 {
		t.Fatalf("sent %v before the oldest was acknowledged (%v)", s.sent, err)
	}
	l.ack(&healsv1.BatchAck{BatchId: 1})
	select {
	case <-l.released:
	default:
		t.Fatal("the main loop was not woken")
	}
	if err := l.resendRetries(s, func() error { return nil }); err != nil || len(s.sent) != 2 || s.sent[0].GetBatchId() != 2 || s.sent[1].GetBatchId() != 3 {
		t.Fatalf("after the ack sent %v (%v)", s.sent, err)
	}
	if l.sends[2] != 2 || l.sends[3] != 2 {
		t.Fatalf("sends %v: each resend counts", l.sends)
	}
}

// End to end: after a reconnect the oldest pending batch goes first, and the
// ones behind it follow once it is acknowledged.
func TestPendingBatchesFollowTheOldestAfterAReconnect(t *testing.T) {
	h, addr, stop := startAckHealer(t, "", "silent")
	l := runLink(t, testConfig(addr))
	waitStatus(t, l, "ready")
	for _, id := range []string{"a", "b", "c"} {
		l.Enqueue(sig(id))
		nextBatch(t, h)
	}
	waitPending(t, l, 3)
	stop()
	waitStatus(t, l, "disconnected")
	h2, _, _ := startAckHealer(t, addr, "ack")
	var got []uint64
	for range 3 {
		got = append(got, nextBatch(t, h2).GetBatchId())
	}
	if got[0] != 1 || got[1] != 2 || got[2] != 3 {
		t.Fatalf("resent %v, want 1 then 2 and 3", got)
	}
	waitPending(t, l, 0)
}

// The acks that answer the probe's own batches are not counted as the
// healer's messages: a flood of signals that makes more than
// MaxHealerMessagesPerMinute batches in a minute, each acknowledged, keeps
// its session.
func TestAcksForTheProbesBatchesDoNotCountAsAFlood(t *testing.T) {
	h, addr, _ := startAckHealer(t, "", "ack")
	n := MaxHealerMessagesPerMinute + 200
	cfg := testConfig(addr)
	cfg.MaxBuffer = 2 * n
	cfg.MaxBackoff = 5 * time.Second // a flooded session would wait this long
	l := New(cfg)
	for i := range n {
		l.Enqueue(sig(fmt.Sprint(i)))
	}
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	go l.Run(ctx)
	// The healer takes one signal per batch (MaxBatchSize 1).
	deadline := time.After(60 * time.Second)
	for got := 0; got < n; {
		select {
		case b := <-h.got:
			got += len(b.GetSignals())
		case <-deadline:
			t.Fatalf("the healer got %d of %d signals", got, n)
		}
	}
	waitPending(t, l, 0)
	if s := h.hellos.Load(); s != 1 {
		t.Fatalf("%d sessions: acks for the probe's batches ended one as a flood", s)
	}
}

// Only the first ack after each send of a pending batch answers it; a
// repeat, or an ack for a batch not pending, counts as the healer's message.
func TestOnlyTheFirstAckAfterASendAnswersIt(t *testing.T) {
	l := New(testConfig("unused"))
	l.acks = true
	l.keep(&healsv1.SignalBatch{Signals: []*healsv1.Signal{sig("a")}})
	retry := &healsv1.BatchAck{BatchId: 1, Retry: true}
	if !l.ack(retry) || l.ack(retry) {
		t.Fatal("want the first retry ack to answer the send, and the repeat not")
	}
	if l.ack(&healsv1.BatchAck{BatchId: 1}) {
		t.Fatal("an ack with no send since the last was taken as an answer")
	}
	if l.ack(&healsv1.BatchAck{BatchId: 7}) {
		t.Fatal("an ack for a batch never sent was taken as an answer")
	}
}

// resultStream records what is sent, and queues a result after the first
// batch.
type resultStream struct {
	linkStream
	box    *outbox
	sent   []*healsv1.ProbeMessage
	result *healsv1.TreatmentResult
}

func (s *resultStream) Send(m *healsv1.ProbeMessage) error {
	s.sent = append(s.sent, m)
	if s.result != nil && m.GetSignals() != nil {
		queue(s.box, queued{res: s.result, done: func() {}})
		s.result = nil
	}
	return nil
}

// The batches released after a reconnect go out with the queued results
// between them, as a flush's do: a backlog of resends can't hold back a
// step's result.
func TestResendsDoNotHoldBackResults(t *testing.T) {
	l := New(testConfig("unused"))
	l.cfg.Log = quiet()
	l.acks = true
	for _, id := range []string{"a", "b", "c", "d"} {
		l.keep(&healsv1.SignalBatch{Signals: []*healsv1.Signal{sig(id)}})
	}
	if err := l.resendPending(&sink{}); err != nil {
		t.Fatal(err)
	}
	l.ack(&healsv1.BatchAck{BatchId: 1})
	box := newOutbox()
	s := &resultStream{box: box, result: &healsv1.TreatmentResult{TreatmentId: "t", Outcome: healsv1.Outcome_OUTCOME_APPLIED}}
	if err := l.resendRetries(s, func() error { return l.sendResults(s, box) }); err != nil {
		t.Fatal(err)
	}
	if len(s.sent) != 4 || s.sent[1].GetTreatmentResult().GetTreatmentId() != "t" {
		t.Fatalf("the result didn't go out right after the first resent batch: %v", s.sent)
	}
}
