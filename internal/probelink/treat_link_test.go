package probelink

import (
	"context"
	"net"
	"strings"
	"testing"
	"time"

	healsv1 "github.com/heals-dev/sdk-go/internal/healsv1"
	"google.golang.org/grpc"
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
