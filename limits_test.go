package heals

import (
	"context"
	"io"
	"log/slog"
	"testing"
	"time"

	"github.com/heals-dev/sdk-go/internal/admission"
	healsv1 "github.com/heals-dev/sdk-go/internal/healsv1"
)

// A peer without the key that replays one envelope the key signed earlier
// is cut short like one with bad signatures: past maxBadSignatures in a
// minute a step is refused before its signature is checked.
func TestReplayingASignedStepIsCutShort(t *testing.T) {
	key := newKey(t)
	keys, err := admission.ReadPinned(key.file)
	if err != nil {
		t.Fatal(err)
	}
	remedies := map[string]Remedy{
		"bump": {Name: "bump", Description: "x", Reversibility: ForwardOnly,
			Apply: func(context.Context, map[string]any) (any, error) { return nil, nil }},
	}
	e := newExecutor(Config{Patient: "checkout", RemedyTimeout: time.Second, Log: slog.New(slog.NewTextHandler(io.Discard, nil))}, keys, remedies)
	signed := key.treatment(t, func(s *healsv1.TreatmentStep) { s.Remedy = "bump" }).GetTreatment().GetEnvelope()
	if r := e.handle(context.Background(), "checkout", "s", signed); r.GetOutcome() != healsv1.Outcome_OUTCOME_APPLIED {
		t.Fatalf("first send: %v", r)
	}
	for i := range maxBadSignatures {
		if r := e.handle(context.Background(), "checkout", "s", signed); r.GetRejectReason() != healsv1.RejectReason_REJECT_REASON_REPLAY {
			t.Fatalf("replay %d: %v", i, r)
		}
	}
	if r := e.handle(context.Background(), "checkout", "s", signed); r.GetRejectReason() != healsv1.RejectReason_REJECT_REASON_RATE_LIMITED {
		t.Fatalf("past the limit: %v, want rate_limited without verifying", r)
	}
}
