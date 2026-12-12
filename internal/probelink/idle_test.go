package probelink

import (
	"context"
	"net"
	"testing"
	"time"

	healsv1 "github.com/heals-dev/sdk-go/internal/healsv1"
	"google.golang.org/grpc"
	"google.golang.org/protobuf/types/known/timestamppb"
)

// quietHealer welcomes the probe with 1 s heartbeats and reads everything;
// with answer it answers each heartbeat, as the healer does, else it never
// sends anything again.
type quietHealer struct {
	healsv1.UnimplementedProbeLinkServer
	answer bool
	hellos chan struct{}
}

func (h *quietHealer) Connect(stream grpc.BidiStreamingServer[healsv1.ProbeMessage, healsv1.HealerMessage]) error {
	msg, err := stream.Recv()
	if err != nil {
		return nil
	}
	h.hellos <- struct{}{}
	w := &healsv1.Welcome{SessionId: sessionFor(msg.GetHello(), "s-quiet"), HeartbeatSeconds: 1, ProtocolVersion: "1.3"}
	_ = stream.Send(&healsv1.HealerMessage{Body: &healsv1.HealerMessage_Welcome{Welcome: w}})
	for {
		m, err := stream.Recv()
		if err != nil {
			return nil
		}
		if m.GetHeartbeat() != nil && h.answer {
			_ = stream.Send(&healsv1.HealerMessage{Body: &healsv1.HealerMessage_Heartbeat{Heartbeat: &healsv1.Heartbeat{At: timestamppb.Now()}}})
		}
	}
}

func serveQuiet(t *testing.T, answer bool) *quietHealer {
	t.Helper()
	h := &quietHealer{answer: answer, hellos: make(chan struct{}, 8)}
	lis, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	srv := grpc.NewServer()
	healsv1.RegisterProbeLinkServer(srv, h)
	go func() { _ = srv.Serve(lis) }()
	t.Cleanup(srv.Stop)
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	go New(testConfig(lis.Addr().String())).Run(ctx)
	<-h.hellos
	return h
}

// A healer that goes silent after the Welcome ends the session within a
// few heartbeat intervals, and the link reconnects; one that answers its
// heartbeats keeps it.
func TestASilentHealerEndsTheSession(t *testing.T) {
	silent, answering := serveQuiet(t, false), serveQuiet(t, true)
	select {
	case <-silent.hellos:
	case <-time.After((IdleHeartbeats + 3) * time.Second):
		t.Fatal("a healer silent since the Welcome kept the session")
	}
	select {
	case <-answering.hellos:
		t.Fatal("a healer that answers heartbeats lost its session")
	default:
	}
}

// The healer's heartbeat interval is bounded: a huge one can't turn off the
// silence check, nor the heartbeats that keep sends (and their timeout)
// going.
func TestTheHeartbeatIntervalIsBounded(t *testing.T) {
	for secs, want := range map[uint32]time.Duration{0: time.Second, 1: time.Second, 30: 30 * time.Second, 60: MaxHeartbeat, 61: MaxHeartbeat, 1<<32 - 1: MaxHeartbeat} {
		if got := heartbeat(&healsv1.Welcome{HeartbeatSeconds: secs}); got != want {
			t.Errorf("heartbeat_seconds %d: %s, want %s", secs, got, want)
		}
	}
}
