package probelink

import (
	"context"
	"log/slog"
	"net"
	"strings"
	"testing"
	"time"

	healsv1 "github.com/heals-dev/sdk-go/internal/healsv1"
	"google.golang.org/grpc"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/timestamppb"
)

// resultHealer sends one treatment and, once it has read the result, hangs
// up: at once, or (with answer) after answering the next heartbeat.
type resultHealer struct {
	healsv1.UnimplementedProbeLinkServer
	answer bool
	done   chan struct{}
}

func (h *resultHealer) Connect(stream grpc.BidiStreamingServer[healsv1.ProbeMessage, healsv1.HealerMessage]) error {
	msg, err := stream.Recv()
	if err != nil {
		return nil
	}
	w := &healsv1.Welcome{SessionId: sessionFor(msg.GetHello(), "s-result"), HeartbeatSeconds: 1, ProtocolVersion: "1.3"}
	_ = stream.Send(&healsv1.HealerMessage{Body: &healsv1.HealerMessage_Welcome{Welcome: w}})
	payload, _ := proto.Marshal(&healsv1.TreatmentStep{TreatmentId: "t-1"})
	req := &healsv1.TreatmentRequest{Envelope: &healsv1.SignedEnvelope{Payload: payload}}
	_ = stream.Send(&healsv1.HealerMessage{Body: &healsv1.HealerMessage_Treatment{Treatment: req}})
	got := false
	for {
		m, err := stream.Recv()
		if err != nil {
			return nil
		}
		if m.GetTreatmentResult() != nil {
			got = true
			if !h.answer {
				close(h.done)
				return nil
			}
		}
		if m.GetHeartbeat() != nil && h.answer {
			_ = stream.Send(&healsv1.HealerMessage{Body: &healsv1.HealerMessage_Heartbeat{Heartbeat: &healsv1.Heartbeat{At: timestamppb.Now()}}})
			if got {
				time.Sleep(200 * time.Millisecond) // the answer reaches the probe
				close(h.done)
				return nil
			}
		}
	}
}

const unconfirmedMsg = "heals: treatment result may not have reached the healer: its session ended before the healer answered a later heartbeat"

func runResultHealer(t *testing.T, answer bool) *records {
	t.Helper()
	h := &resultHealer{answer: answer, done: make(chan struct{})}
	lis, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	srv := grpc.NewServer()
	healsv1.RegisterProbeLinkServer(srv, h)
	go func() { _ = srv.Serve(lis) }()
	t.Cleanup(srv.Stop)
	rec := &records{}
	cfg := testConfig(lis.Addr().String())
	cfg.MinBackoff = time.Minute // one session
	cfg.Log = slog.New(rec)
	cfg.Treat = func(context.Context, string, string, *healsv1.SignedEnvelope) *healsv1.TreatmentResult {
		return &healsv1.TreatmentResult{TreatmentId: "t-1", Outcome: healsv1.Outcome_OUTCOME_APPLIED, UndoRef: "u-1"}
	}
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	l := New(cfg)
	go l.Run(ctx)
	select {
	case <-h.done:
	case <-time.After(10 * time.Second):
		t.Fatal("the healer never got the result")
	}
	waitStatus(t, l, "disconnected")
	return rec
}

// A result sent on a session that ends before the healer answers a later
// heartbeat is logged as possibly undelivered, with its undo ref; one the
// healer confirmed that way is not.
func TestAnUnconfirmedResultIsLoggedWhenTheSessionEnds(t *testing.T) {
	m := runResultHealer(t, false).find(unconfirmedMsg)
	if m == nil || !strings.Contains(m["undo_ref"].String(), "u-1") {
		t.Fatalf("an unconfirmed result was not logged: %v", m)
	}
	if m := runResultHealer(t, true).find(unconfirmedMsg); m != nil {
		t.Fatalf("a confirmed result was logged as possibly undelivered: %v", m)
	}
}
