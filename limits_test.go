package heals

import (
	"context"
	"errors"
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

// A step refused by the remedy's Validate counts towards the per-minute
// limit, like one that ran: params the remedy refuses can't make Validate
// run without bound.
func TestAStepRefusedByValidateCountsTowardsTheLimit(t *testing.T) {
	key := newKey(t)
	keys, err := admission.ReadPinned(key.file)
	if err != nil {
		t.Fatal(err)
	}
	validated := 0
	remedies := map[string]Remedy{
		"bump": {Name: "bump", Description: "x", Reversibility: ForwardOnly,
			Validate: func(map[string]any) error { validated++; return errors.New("no") },
			Apply:    func(context.Context, map[string]any) (any, error) { return nil, nil }},
	}
	e := newExecutor(Config{Patient: "checkout", MaxTreatmentsPerMinute: 3, RemedyTimeout: time.Second, Log: slog.New(slog.NewTextHandler(io.Discard, nil))}, keys, remedies)
	for i := range 5 {
		env := key.treatment(t, func(s *healsv1.TreatmentStep) { s.Remedy = "bump" }).GetTreatment().GetEnvelope()
		r := e.handle(context.Background(), "checkout", "s", env)
		want := healsv1.RejectReason_REJECT_REASON_INVALID_PARAMS
		if i >= 3 {
			want = healsv1.RejectReason_REJECT_REASON_RATE_LIMITED
		}
		if r.GetRejectReason() != want {
			t.Fatalf("step %d: %v, want %v", i, r, want)
		}
	}
	if validated != 3 {
		t.Fatalf("validate ran %d times, want 3", validated)
	}
}

// A wall clock stepped back past the time a nonce was forgotten at doesn't
// make its step fresh again: the executor's time never moves back.
func TestAClockSteppedBackDoesNotReadmitAForgottenNonce(t *testing.T) {
	key := newKey(t)
	keys, err := admission.ReadPinned(key.file)
	if err != nil {
		t.Fatal(err)
	}
	runs := 0
	remedies := map[string]Remedy{
		"bump": {Name: "bump", Description: "x", Reversibility: ForwardOnly,
			Apply: func(context.Context, map[string]any) (any, error) { runs++; return nil, nil }},
	}
	e := newExecutor(Config{Patient: "checkout", RemedyTimeout: time.Second, Log: slog.New(slog.NewTextHandler(io.Discard, nil))}, keys, remedies)
	start := time.Now()
	clock := start
	e.now = func() time.Time { return clock }
	signed := key.treatment(t, func(s *healsv1.TreatmentStep) { s.Remedy = "bump" }).GetTreatment().GetEnvelope()
	if r := e.handle(context.Background(), "checkout", "s", signed); r.GetOutcome() != healsv1.Outcome_OUTCOME_APPLIED {
		t.Fatalf("first send: %v", r)
	}
	// Later, past the step's expiry, any step makes the executor forget its
	// nonce; then the clock steps back.
	clock = start.Add(10 * time.Minute)
	e.handle(context.Background(), "checkout", "s", &healsv1.SignedEnvelope{KeyId: "nobody"})
	if len(e.nonces) != 0 {
		t.Fatal("the nonce was not forgotten")
	}
	clock = start
	if r := e.handle(context.Background(), "checkout", "s", signed); r.GetRejectReason() != healsv1.RejectReason_REJECT_REASON_EXPIRED {
		t.Fatalf("after the clock stepped back: %v", r)
	}
	if runs != 1 {
		t.Fatalf("runs: %d", runs)
	}
}
