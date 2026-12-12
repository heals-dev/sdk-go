package probelink

import (
	"context"
	"testing"
	"time"

	healsv1 "github.com/heals-dev/sdk-go/internal/healsv1"
	"google.golang.org/grpc"
)

// agingHealer welcomes each probe, answers every heartbeat, sends each
// session one treatment step when step is set, and records the messages of
// each session in order (a Hello starts one).
type agingHealer struct {
	healsv1.UnimplementedProbeLinkServer
	step bool
	got  chan *healsv1.ProbeMessage
}

func (h *agingHealer) Connect(stream grpc.BidiStreamingServer[healsv1.ProbeMessage, healsv1.HealerMessage]) error {
	msg, err := stream.Recv()
	if err != nil {
		return nil
	}
	h.got <- msg
	w := &healsv1.Welcome{SessionId: sessionFor(msg.GetHello(), "s-age"), HeartbeatSeconds: 1}
	if stream.Send(&healsv1.HealerMessage{Body: &healsv1.HealerMessage_Welcome{Welcome: w}}) != nil {
		return nil
	}
	if h.step {
		req := &healsv1.TreatmentRequest{Envelope: &healsv1.SignedEnvelope{}}
		if stream.Send(&healsv1.HealerMessage{Body: &healsv1.HealerMessage_Treatment{Treatment: req}}) != nil {
			return nil
		}
	}
	for {
		m, err := stream.Recv()
		if err != nil {
			return nil
		}
		h.got <- m
		if m.GetHeartbeat() != nil {
			if stream.Send(&healsv1.HealerMessage{Body: &healsv1.HealerMessage_Heartbeat{Heartbeat: &healsv1.Heartbeat{}}}) != nil {
				return nil
			}
		}
	}
}

// A session ends at its maximum age however well the healer answers, so
// the next connection checks the healer's certificate (and CRL) again.
func TestASessionEndsAtItsMaximumAge(t *testing.T) {
	h := &agingHealer{got: make(chan *healsv1.ProbeMessage, 1000)}
	addr := serveHealer(t, h)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	l := New(testConfig(addr))
	l.maxAge = 100 * time.Millisecond
	go l.Run(ctx)

	hellos := 0
	deadline := time.After(10 * time.Second)
	for hellos < 3 {
		select {
		case m := <-h.got:
			if m.GetHello() != nil {
				hellos++
			}
		case <-deadline:
			t.Fatalf("%d connections in 10 s: a session that answers heartbeats outlived its maximum age", hellos)
		}
	}
}

// A session with a step in flight goes on no longer than its grace past
// its maximum age.
func TestASessionEndsAfterItsGraceWhateverIsInFlight(t *testing.T) {
	h := &agingHealer{step: true, got: make(chan *healsv1.ProbeMessage, 1000)}
	addr := serveHealer(t, h)
	release := make(chan struct{})
	defer close(release)
	cfg := testConfig(addr)
	cfg.Treat = func(context.Context, string, string, *healsv1.SignedEnvelope) *healsv1.TreatmentResult {
		<-release
		return &healsv1.TreatmentResult{Outcome: healsv1.Outcome_OUTCOME_REJECTED}
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	l := New(cfg)
	l.maxAge, l.ageGrace = 50*time.Millisecond, 50*time.Millisecond
	go l.Run(ctx)

	hellos := 0
	deadline := time.After(10 * time.Second)
	for hellos < 2 {
		select {
		case m := <-h.got:
			if m.GetHello() != nil {
				hellos++
			}
		case <-deadline:
			t.Fatal("a step that never finishes held the session past its maximum age")
		}
	}
}

// A session past its maximum age waits for its step to finish, sends the
// result, and ends only once the healer has confirmed it (answered a later
// heartbeat): the end never makes a result undelivered.
func TestASessionAtItsMaximumAgeWaitsForItsStep(t *testing.T) {
	h := &agingHealer{step: true, got: make(chan *healsv1.ProbeMessage, 1000)}
	addr := serveHealer(t, h)
	release := make(chan struct{})
	undelivered := make(chan *healsv1.TreatmentResult, 4)
	cfg := testConfig(addr)
	cfg.Treat = func(context.Context, string, string, *healsv1.SignedEnvelope) *healsv1.TreatmentResult {
		<-release
		return &healsv1.TreatmentResult{TreatmentId: "t", Outcome: healsv1.Outcome_OUTCOME_APPLIED, UndoRef: "u"}
	}
	cfg.Undelivered = func(rs ...*healsv1.TreatmentResult) {
		for _, r := range rs {
			undelivered <- r
		}
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	l := New(cfg)
	l.maxAge, l.ageGrace = 50*time.Millisecond, time.Hour
	go l.Run(ctx)

	deadline := time.After(20 * time.Second)
	next := func() *healsv1.ProbeMessage {
		t.Helper()
		select {
		case m := <-h.got:
			return m
		case <-deadline:
			t.Fatal("timed out waiting for the probe to reconnect")
			return nil
		}
	}
	if next().GetHello() == nil {
		t.Fatal("no Hello")
	}
	// The step runs while the session is past its age: it stays up.
	for range 2 {
		if m := next(); m.GetHello() != nil {
			t.Fatal("the session ended while its step was running")
		}
	}
	close(release)
	result, beatAfter := false, false
	for {
		m := next()
		if m.GetHello() != nil {
			break
		}
		if m.GetTreatmentResult() != nil {
			result = true
		} else if result && m.GetHeartbeat() != nil {
			beatAfter = true
		}
	}
	if !result || !beatAfter {
		t.Fatalf("the session ended before its result was confirmed (result sent %v, heartbeat after it %v)", result, beatAfter)
	}
	select {
	case r := <-undelivered:
		t.Fatalf("result undelivered: %v", r)
	default:
	}
}
