package heals

import (
	"context"
	"io"
	"log/slog"
	"testing"
	"time"

	healsv1 "github.com/heals-dev/sdk-go/internal/healsv1"
	"google.golang.org/protobuf/types/known/structpb"
)

func TestSmokeNoopIsOfferedAndDoesNothing(t *testing.T) {
	h, addr, _ := startHealer(t, "", true)
	key := newKey(t)
	p, err := New(Config{
		Patient: "checkout", Healer: addr, HealerKeys: []string{key.file},
		FlushEvery: 20 * time.Millisecond, MinBackoff: 20 * time.Millisecond, MaxBackoff: 200 * time.Millisecond,
		Log: slog.New(slog.NewTextHandler(io.Discard, nil)),
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := p.Remedy(SmokeNoop()); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	p.Start(ctx)

	// The descriptor every heals probe gives smoke_noop.
	rs := recv(t, h.hello).GetRemedies()
	if len(rs) != 1 || rs[0].GetName() != "smoke_noop" || rs[0].GetLevel() != 0 ||
		rs[0].GetReversibility() != healsv1.Reversibility_REVERSIBILITY_REVERSIBLE ||
		rs[0].GetDomain() != healsv1.Domain_DOMAIN_OPS || rs[0].GetBlastRadius() != healsv1.BlastRadius_BLAST_RADIUS_PROCESS ||
		rs[0].GetDescription() == "" {
		t.Fatalf("remedies: %v", rs)
	}
	waitFor(t, func() bool { return p.Status().State == "ready" })

	// Params are refused; none is applied and undone.
	h.out <- key.treatment(t, h.bind(func(s *healsv1.TreatmentStep) { s.Remedy = "smoke_noop" }))
	if r := recv(t, h.results); r.GetOutcome() == healsv1.Outcome_OUTCOME_APPLIED {
		t.Fatalf("with params: %v", r)
	}
	empty, _ := structpb.NewStruct(nil)
	h.out <- key.treatment(t, h.bind(func(s *healsv1.TreatmentStep) { s.Remedy, s.Params, s.StepIndex = "smoke_noop", empty, 1 }))
	r := recv(t, h.results)
	if r.GetOutcome() != healsv1.Outcome_OUTCOME_APPLIED {
		t.Fatalf("apply: %v", r)
	}
	h.out <- key.treatment(t, h.bind(func(s *healsv1.TreatmentStep) {
		s.Remedy, s.Action, s.UndoRef, s.StepIndex, s.Params = "smoke_noop", healsv1.Action_ACTION_ROLLBACK, r.GetUndoRef(), 1000, nil
	}))
	if u := recv(t, h.results); u.GetOutcome() != healsv1.Outcome_OUTCOME_ROLLED_BACK {
		t.Fatalf("undo: %v", u)
	}
}
