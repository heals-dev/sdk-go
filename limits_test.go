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
	"google.golang.org/protobuf/types/known/timestamppb"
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

// fakeClocks makes e's wall clock *wall and its monotonic clock the time
// *mono has moved on since; the test moves either alone.
func fakeClocks(e *executor, wall, mono *time.Time) {
	start := *mono
	e.now = func() time.Time { return *wall }
	e.mono = func() time.Duration { return mono.Sub(start) }
}

func clockExecutor(t *testing.T, key healerKey, runs *int) *executor {
	t.Helper()
	keys, err := admission.ReadPinned(key.file)
	if err != nil {
		t.Fatal(err)
	}
	remedies := map[string]Remedy{
		"bump": {Name: "bump", Description: "x", Reversibility: ForwardOnly,
			Apply: func(context.Context, map[string]any) (any, error) { *runs++; return nil, nil }},
	}
	return newExecutor(Config{Patient: "checkout", RemedyTimeout: time.Second, Log: slog.New(slog.NewTextHandler(io.Discard, nil))}, keys, remedies)
}

// A wall clock stepped back past the time a nonce was forgotten at doesn't
// make its step fresh again: a forgotten nonce raises a floor of healer-
// signed expiry, which no local clock moves.
func TestAClockSteppedBackDoesNotReadmitAForgottenNonce(t *testing.T) {
	key := newKey(t)
	runs := 0
	e := clockExecutor(t, key, &runs)
	start := time.Now()
	wall, mono := start, start
	fakeClocks(e, &wall, &mono)
	signed := key.treatment(t, func(s *healsv1.TreatmentStep) { s.Remedy = "bump" }).GetTreatment().GetEnvelope()
	if r := e.handle(context.Background(), "checkout", "s", signed); r.GetOutcome() != healsv1.Outcome_OUTCOME_APPLIED {
		t.Fatalf("first send: %v", r)
	}
	// Later, past the nonce's age, any step makes the executor forget it;
	// then the clock steps back.
	wall, mono = start.Add(10*time.Minute), start.Add(10*time.Minute)
	e.handle(context.Background(), "checkout", "s", &healsv1.SignedEnvelope{KeyId: "nobody"})
	if len(e.nonces) != 0 {
		t.Fatal("the nonce was not forgotten")
	}
	wall = start
	if r := e.handle(context.Background(), "checkout", "s", signed); r.GetRejectReason() != healsv1.RejectReason_REJECT_REASON_REPLAY {
		t.Fatalf("after the clock stepped back: %v", r)
	}
	if runs != 1 {
		t.Fatalf("runs: %d", runs)
	}
}

// A wall clock stepped forward, even for one step, forgets no nonce (they
// age on the monotonic clock), and once it is corrected steps run again:
// no reading is kept past the moment it was wrong.
func TestAClockSteppedForwardOnceDoesNotLockStepsOut(t *testing.T) {
	key := newKey(t)
	runs := 0
	e := clockExecutor(t, key, &runs)
	start := time.Now()
	wall, mono := start, start
	fakeClocks(e, &wall, &mono)
	signed := key.treatment(t, func(s *healsv1.TreatmentStep) { s.Remedy = "bump" }).GetTreatment().GetEnvelope()
	if r := e.handle(context.Background(), "checkout", "s", signed); r.GetOutcome() != healsv1.Outcome_OUTCOME_APPLIED {
		t.Fatalf("first send: %v", r)
	}
	// A year ahead: steps sent meanwhile are expired, up to the bad-step limit.
	wall = start.Add(365 * 24 * time.Hour)
	for range maxBadSignatures + 2 {
		e.handle(context.Background(), "checkout", "s", key.treatment(t, nil).GetTreatment().GetEnvelope())
	}
	if len(e.nonces) != 1 {
		t.Fatalf("nonces kept: %d, want 1", len(e.nonces))
	}
	// Corrected; once the bad-step minute has passed (on the monotonic
	// clock) steps run, and the first one's replay is still refused.
	wall = start.Add(61 * time.Second)
	mono = start.Add(61 * time.Second)
	if r := e.handle(context.Background(), "checkout", "s", signed); r.GetRejectReason() != healsv1.RejectReason_REJECT_REASON_REPLAY {
		t.Fatalf("replay after the correction: %v", r)
	}
	fresh := key.treatment(t, func(s *healsv1.TreatmentStep) {
		s.IssuedAt, s.ExpiresAt = timestamppb.New(wall), timestamppb.New(wall.Add(time.Minute))
	}).GetTreatment().GetEnvelope()
	if r := e.handle(context.Background(), "checkout", "s", fresh); r.GetOutcome() != healsv1.Outcome_OUTCOME_APPLIED {
		t.Fatalf("a step after the correction: %v", r)
	}
}

// A probe started while the wall clock was ahead admits steps once the
// clock is corrected: when the store started is read on the corrected
// clock (now less the monotonic time since), not kept from the start.
func TestAProbeStartedWithTheClockAheadAdmitsStepsOnceCorrected(t *testing.T) {
	key := newKey(t)
	runs := 0
	real := time.Now()
	wall, mono := real.Add(time.Hour), real
	clocks := func(e *executor) { fakeClocks(e, &wall, &mono) }
	e := clockExecutor(t, key, &runs)
	clocks(e)
	wall, mono = real.Add(5*time.Second), real.Add(5*time.Second)
	env := key.treatment(t, func(s *healsv1.TreatmentStep) {
		s.IssuedAt, s.ExpiresAt = timestamppb.New(wall), timestamppb.New(wall.Add(time.Minute))
	}).GetTreatment().GetEnvelope()
	if r := e.handle(context.Background(), "checkout", "s", env); r.GetOutcome() != healsv1.Outcome_OUTCOME_APPLIED {
		t.Fatalf("after the correction: %v", r)
	}
	// A step issued before the start is still expired.
	old := key.treatment(t, func(s *healsv1.TreatmentStep) {
		s.IssuedAt, s.ExpiresAt = timestamppb.New(real.Add(-time.Second)), timestamppb.New(real.Add(time.Minute))
	}).GetTreatment().GetEnvelope()
	if r := e.handle(context.Background(), "checkout", "s", old); r.GetRejectReason() != healsv1.RejectReason_REJECT_REASON_EXPIRED {
		t.Fatalf("a step issued before the start: %v", r)
	}
}
