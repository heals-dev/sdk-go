package heals

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"log/slog"
	"sync"
	"sync/atomic"
	"time"

	"github.com/heals-dev/sdk-go/internal/admission"
	healsv1 "github.com/heals-dev/sdk-go/internal/healsv1"
	link "github.com/heals-dev/sdk-go/internal/probelink"
	"google.golang.org/protobuf/proto"
)

// Undo values are bounded: at most maxUndo are kept, each for at most
// undoTTL. Past either bound the oldest is forgotten, and a rollback of a
// forgotten ref is refused (invalid_params, as for any unknown undo_ref).
const (
	maxUndo = 1000
	// The healer rolls back within its settle window, minutes after the apply.
	undoTTL = 24 * time.Hour
)

// executor admits and runs treatment steps, one at a time.
type executor struct {
	keys     map[string]admission.Key
	remedies map[string]Remedy
	patient  string
	perMin   int
	timeout  time.Duration
	log      *slog.Logger
	now      func() time.Time

	// kill is the local kill switch: atomic, so turning it on never waits
	// for a running step. handle reads it at admission and again right
	// before the remedy (or rollback) runs.
	kill atomic.Bool

	mu     sync.Mutex
	nonces map[string]time.Time
	// started is when nonces was created: steps issued before it are
	// refused, so a restart (an empty store) can't readmit a step that ran.
	started time.Time
	recent  []time.Time
	undo    map[string]undoEntry
	undoSeq uint64 // insertion order of undo entries: the lowest is the oldest
	maxUndo int    // maxUndo; a field so tests can lower it
}

type undoEntry struct {
	remedy string
	undo   any
	at     time.Time
	seq    uint64
}

func newExecutor(cfg Config, keys map[string]admission.Key, remedies map[string]Remedy) *executor {
	e := &executor{
		keys: keys, remedies: remedies, patient: cfg.Patient, perMin: cfg.MaxTreatmentsPerMinute,
		timeout: cfg.RemedyTimeout, log: cfg.Log, now: time.Now,
		nonces: map[string]time.Time{}, started: time.Now(), undo: map[string]undoEntry{},
		maxUndo: maxUndo,
	}
	e.kill.Store(cfg.KillSwitch)
	if e.perMin <= 0 {
		e.perMin = 6
	}
	if e.timeout <= 0 {
		e.timeout = 10 * time.Second
	}
	return e
}

func (e *executor) setKillSwitch(on bool) { e.kill.Store(on) }

// handle admits and runs one step that arrived on the link session `session`
// (a step issued for any other session is a replay); it always returns a
// result. ctx lives as long as that session: a step still queued (waiting
// for e.mu) when the session ends is refused as a replay, without running,
// since its result and undo_ref could no longer reach the healer.
func (e *executor) handle(ctx context.Context, patient, session string, env *healsv1.SignedEnvelope) *healsv1.TreatmentResult {
	e.mu.Lock()
	defer e.mu.Unlock()
	if ctx.Err() != nil {
		e.log.Warn("heals: treatment refused: its session ended", "reason", admission.Replay)
		return rejected(env, nil, admission.Replay)
	}
	now := e.now()
	e.prune(now)

	var params map[string]any
	step, reason := admission.Admit(env, admission.Context{
		Keys:           e.keys,
		Patient:        patient,
		Now:            now,
		StoreStartedAt: e.started,
		SessionID:      session,
		SeenNonce:      func(n []byte) bool { _, seen := e.nonces[hex.EncodeToString(n)]; return seen },
		Registered:     func(name string) bool { _, ok := e.remedies[name]; return ok },
		KillSwitch:     e.kill.Load(),
		WithinLimits:   func(*healsv1.TreatmentStep) bool { return len(e.recent) < e.perMin },
		Validate: func(s *healsv1.TreatmentStep) error {
			params = s.GetParams().AsMap()
			return e.validate(s, params)
		},
	})
	// A step refused past the session check spends its nonce as well: sent
	// again later in the session, it is a replay, not a second chance.
	if step != nil && admission.SpendsNonce(reason) {
		e.nonces[hex.EncodeToString(step.GetNonce())] = step.GetExpiresAt().AsTime().Add(admission.Skew)
	}
	if reason != "" {
		e.log.Warn("heals: treatment refused", "reason", reason)
		return rejected(env, step, reason)
	}
	e.recent = append(e.recent, now)
	// Validation may have taken a while: the switch is read again right
	// before the remedy (or rollback) runs.
	if e.kill.Load() {
		e.log.Warn("heals: treatment refused", "reason", admission.KillSwitch)
		return rejected(env, step, admission.KillSwitch)
	}
	// So may the session have ended.
	if ctx.Err() != nil {
		e.log.Warn("heals: treatment refused: its session ended", "reason", admission.Replay)
		return rejected(env, step, admission.Replay)
	}
	res := e.run(ctx, step, params)
	// Ids and names in the step are the healer's: logged quoted and bounded.
	e.log.Info("heals: treatment step", "treatment", link.LogString(step.GetTreatmentId()), "step", step.GetStepIndex(),
		"action", step.GetAction(), "remedy", link.LogString(step.GetRemedy()), "outcome", res.GetOutcome())
	return res
}

func (e *executor) validate(s *healsv1.TreatmentStep, params map[string]any) error {
	r := e.remedies[s.GetRemedy()]
	switch s.GetAction() {
	case healsv1.Action_ACTION_APPLY:
		if r.Validate == nil {
			return nil
		}
		// Within the deadline, like the remedy: a validate that hangs or
		// panics fails the step instead of holding the executor (and every
		// later step) or taking the service down.
		ctx, cancel := context.WithTimeout(context.Background(), e.timeout)
		defer cancel()
		return safe(ctx, func(context.Context) error { return r.Validate(params) })
	case healsv1.Action_ACTION_ROLLBACK:
		u, ok := e.undo[s.GetUndoRef()]
		if !ok || u.remedy != s.GetRemedy() {
			return errors.New("unknown undo_ref")
		}
		return nil
	}
	return errors.New("unknown action")
}

func (e *executor) run(ctx context.Context, s *healsv1.TreatmentStep, params map[string]any) *healsv1.TreatmentResult {
	r := e.remedies[s.GetRemedy()]
	started := time.Now()
	ctx, cancel := context.WithTimeout(ctx, e.timeout)
	defer cancel()
	res := &healsv1.TreatmentResult{TreatmentId: s.GetTreatmentId(), StepIndex: s.GetStepIndex()}

	if s.GetAction() == healsv1.Action_ACTION_ROLLBACK {
		ref := s.GetUndoRef()
		res.UndoRef = ref
		err := errors.New("forward_only")
		if r.Rollback != nil {
			// The undo is used up when its rollback starts, whatever the
			// outcome: a rollback that fails or overruns can't run twice.
			entry := e.undo[ref]
			delete(e.undo, ref)
			err = safe(ctx, func(ctx context.Context) error { return r.Rollback(ctx, entry.undo) })
		}
		if err != nil {
			res.Outcome, res.Detail = healsv1.Outcome_OUTCOME_FAILED, short(err)
		} else {
			res.Outcome = healsv1.Outcome_OUTCOME_ROLLED_BACK
		}
	} else {
		// The undo ref is chosen up front: a remedy that overruns its deadline
		// is reported FAILED with this ref, and if it still completes, its undo
		// is kept under it so the healer can roll it back.
		ref := newRef()
		var (
			lmu            sync.Mutex
			finished, late bool
			undo           any
			ferr           error
		)
		remedy := s.GetRemedy()
		err := safe(ctx, func(ctx context.Context) error {
			u, err := r.Apply(ctx, params)
			lmu.Lock()
			defer lmu.Unlock()
			finished, undo, ferr = true, u, err
			if late && err == nil {
				go e.keepLate(ref, remedy, u)
			}
			return err
		})
		lmu.Lock()
		if finished {
			err = ferr
		} else if errors.Is(err, context.DeadlineExceeded) || errors.Is(err, context.Canceled) {
			late = true
		}
		u := undo
		lmu.Unlock()
		switch {
		case late:
			res.Outcome, res.UndoRef = healsv1.Outcome_OUTCOME_FAILED, ref
			res.Detail = "overran deadline; if it still completes, undo_ref " + ref + " rolls it back"
		case err != nil:
			res.Outcome, res.Detail = healsv1.Outcome_OUTCOME_FAILED, short(err)
		default:
			e.keepUndo(ref, remedy, u)
			res.Outcome, res.UndoRef = healsv1.Outcome_OUTCOME_APPLIED, ref
		}
	}
	res.DurationMs = uint32(time.Since(started).Milliseconds())
	return res
}

// keepLate registers the undo of a remedy that completed after its deadline
// (and was reported FAILED), so the healer can still roll it back.
func (e *executor) keepLate(ref, remedy string, undo any) {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.keepUndo(ref, remedy, undo)
	e.log.Warn("remedy completed after its deadline; its undo is kept", "remedy", link.LogString(remedy), "undo_ref", ref)
}

// keepUndo stores an undo under ref, first forgetting the oldest entries
// past maxUndo. Called with e.mu held.
func (e *executor) keepUndo(ref, remedy string, undo any) {
	for len(e.undo) >= e.maxUndo {
		oldest, seq := "", uint64(0)
		for r, u := range e.undo {
			if oldest == "" || u.seq < seq {
				oldest, seq = r, u.seq
			}
		}
		delete(e.undo, oldest)
	}
	e.undoSeq++
	e.undo[ref] = undoEntry{remedy: remedy, undo: undo, at: e.now(), seq: e.undoSeq}
}

// safe runs a remedy with its deadline; a panic or an overrun is an error,
// never a crash of the service. f is not started once ctx is done.
func safe(ctx context.Context, f func(context.Context) error) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	done := make(chan error, 1)
	go func() {
		defer func() {
			if p := recover(); p != nil {
				done <- fmt.Errorf("remedy panicked: %v", p)
			}
		}()
		done <- f(ctx)
	}()
	select {
	case err := <-done:
		return err
	case <-ctx.Done():
		return ctx.Err()
	}
}

func rejected(env *healsv1.SignedEnvelope, step *healsv1.TreatmentStep, reason admission.Reason) *healsv1.TreatmentResult {
	if step == nil {
		step = &healsv1.TreatmentStep{}
		_ = proto.Unmarshal(env.GetPayload(), step)
	}
	return &healsv1.TreatmentResult{
		TreatmentId: step.GetTreatmentId(), StepIndex: step.GetStepIndex(),
		Outcome: healsv1.Outcome_OUTCOME_REJECTED, RejectReason: admission.Wire(reason),
	}
}

func (e *executor) prune(now time.Time) {
	for n, until := range e.nonces {
		if now.After(until) {
			delete(e.nonces, n)
		}
	}
	kept := e.recent[:0]
	for _, t := range e.recent {
		if now.Sub(t) < time.Minute {
			kept = append(kept, t)
		}
	}
	e.recent = kept
	for r, u := range e.undo {
		if now.Sub(u.at) >= undoTTL {
			delete(e.undo, r)
		}
	}
}

func newRef() string {
	b := make([]byte, 16)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

func short(err error) string {
	return cut(err.Error(), 200)
}
