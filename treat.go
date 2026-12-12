package heals

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"log/slog"
	"sort"
	"sync"
	"sync/atomic"
	"time"

	"github.com/heals-dev/sdk-go/internal/admission"
	healsv1 "github.com/heals-dev/sdk-go/internal/healsv1"
	link "github.com/heals-dev/sdk-go/internal/probelink"
)

// Undo values are bounded: at most maxUndo are kept, each for at most
// undoTTL. Past either bound the oldest is forgotten, and a rollback of a
// forgotten ref is refused (invalid_params, as for any unknown undo_ref).
const (
	maxUndo = 1000
	// The healer rolls back within its settle window, minutes after the apply.
	undoTTL = 24 * time.Hour
)

// maxBadSignatures is how many steps with a bad signature, or with a good
// one but refused as expired, replayed or for another patient, are verified
// in a minute. Past it a step is refused (rate_limited) before its signature
// is checked, until the minute has passed: a peer without the signing key,
// even one that holds a step the key signed earlier, can't keep the service
// busy verifying.
const maxBadSignatures = 10

// executor admits and runs treatment steps, one at a time.
type executor struct {
	keys     map[string]admission.Key
	remedies map[string]Remedy
	patient  string
	perMin   int
	timeout  time.Duration
	log      *slog.Logger
	// now is the wall clock: step times are compared with it as it is, never
	// with a ratchet, so one wrong reading lasts only while the clock is
	// wrong. mono is the time elapsed on the monotonic clock since the
	// executor was created: every window (nonces, rate limits, undo age) is
	// kept on it, so no step of the wall clock, back or forward, moves them.
	now  func() time.Time
	mono func() time.Duration

	// kill is the local kill switch: atomic, so turning it on never waits
	// for a running step. handle reads it at admission and again right
	// before the remedy (or rollback) runs.
	kill atomic.Bool

	mu sync.Mutex
	// nonces holds the nonces of steps seen, until maxNonceAge after they
	// came (on mono): past it the step has surely expired. A nonce forgotten
	// raises forgottenUntil to its step's expires_at, and admission refuses
	// any step that expires at or before it as a replay; that is a time the
	// healer signed, so a wall clock stepped back can't make a forgotten
	// step fresh again, and one stepped forward can't lock steps out.
	nonces         map[string]seenNonce
	forgottenUntil time.Time
	recent         []time.Duration // on mono
	badSigs        []time.Duration // bad signatures (see wasted) in the last minute, on mono
	// refusals counts refused steps: the first and every 100th is logged, so
	// a peer can't flood the service log with them.
	refusals uint64
	undo     map[string]undoEntry
	// late holds the undo refs of remedies that overran and may still
	// complete (see lateApply).
	late map[string]lateApply
	// undoSeq counts the changes made here: each apply kept or overrun takes
	// the next (its undo entry's seq, or its lateApply start), and each
	// rollback the healer asked for takes one too. The highest is the newest
	// change: an undo is run here only on a state no change has touched
	// since its apply.
	undoSeq uint64
	maxUndo int // maxUndo; a field so tests can lower it
}

// lateApply is a remedy that overran: start is its own undoSeq, taken as it
// overran, so any change after it is known to be later; undelivered is set
// once its result was undelivered, so the undo is rolled back locally as it
// lands instead of kept, unless a later change was made meanwhile.
type lateApply struct {
	start       uint64
	undelivered bool
}

type undoEntry struct {
	remedy string
	undo   any
	at     time.Duration // on mono
	seq    uint64
}

type seenNonce struct {
	at      time.Duration // on mono
	expires time.Time     // the step's expires_at
}

// maxNonceAge is how long a nonce is kept: past it, its step is past
// expires_at + Skew on any clock that agrees with the healer's within Skew.
const maxNonceAge = admission.MaxLifetime + 2*admission.Skew

func newExecutor(cfg Config, keys map[string]admission.Key, remedies map[string]Remedy) *executor {
	e := &executor{
		keys: keys, remedies: remedies, patient: cfg.Patient, perMin: cfg.MaxTreatmentsPerMinute,
		timeout: cfg.RemedyTimeout, log: cfg.Log, now: time.Now, mono: sinceNow(),
		nonces: map[string]seenNonce{}, undo: map[string]undoEntry{}, late: map[string]lateApply{},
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

// sinceNow is the monotonic time elapsed since it was called.
func sinceNow() func() time.Duration {
	start := time.Now()
	return func() time.Duration { return time.Since(start) }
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
		return e.refuse(env, nil, admission.Replay, "its session ended")
	}
	// The wall clock as it is (step times are compared with it), and the
	// monotonic time that every window is kept on.
	now, mono := e.now().Round(0), e.mono()
	e.prune(mono)
	if len(e.badSigs) >= maxBadSignatures {
		return e.refuse(env, nil, admission.RateLimited, "too many bad signatures; not verified")
	}

	var params map[string]any
	step, reason := admission.Admit(env, admission.Context{
		Keys:    e.keys,
		Patient: patient,
		Now:     now,
		// When the store started, on today's wall clock: the wall clock now
		// less the monotonic time since. It follows a corrected clock, so a
		// clock that was ahead at start doesn't refuse every step after.
		StoreStartedAt: now.Add(-mono),
		SessionID:      session,
		ForgottenUntil: e.forgottenUntil,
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
		e.nonces[hex.EncodeToString(step.GetNonce())] = seenNonce{at: mono, expires: step.GetExpiresAt().AsTime()}
	}
	if wasted(reason) {
		e.badSigs = append(e.badSigs, mono)
	}
	// Validation ran (the step was within the limit): it counts towards the
	// limit like a step that ran, so refused params can't repeat validate
	// work (or leave hung validate goroutines) faster than steps may run.
	if reason == admission.InvalidParams {
		e.recent = append(e.recent, mono)
	}
	if reason != "" {
		return e.refuse(env, step, reason, "")
	}
	e.recent = append(e.recent, mono)
	// Validation may have taken a while: the switch is read again right
	// before the remedy (or rollback) runs.
	if e.kill.Load() {
		return e.refuse(env, step, admission.KillSwitch, "")
	}
	// So may the session have ended.
	if ctx.Err() != nil {
		return e.refuse(env, step, admission.Replay, "its session ended")
	}
	res := e.run(ctx, step, params)
	// Ids and names in the step are the healer's: logged quoted and bounded.
	e.log.Info("heals: treatment step", "treatment", link.LogString(step.GetTreatmentId()), "step", step.GetStepIndex(),
		"action", step.GetAction(), "remedy", link.LogString(step.GetRemedy()), "outcome", res.GetOutcome())
	return res
}

// wasted reports a refusal a peer without the signing key can cause at will:
// a bad signature, or a step the key signed once, sent again (expired, a
// replay, or for another patient). Each costs a signature check, so they
// count together towards maxBadSignatures.
func wasted(r admission.Reason) bool {
	switch r {
	case admission.BadSignature, admission.Expired, admission.Replay, admission.PatientMismatch:
		return true
	}
	return false
}

// refuse answers a step REJECTED. The log line is sampled: the first refusal
// and every 100th, with the count. Called with e.mu held.
func (e *executor) refuse(env *healsv1.SignedEnvelope, step *healsv1.TreatmentStep, reason admission.Reason, why string) *healsv1.TreatmentResult {
	e.refusals++
	if n := e.refusals; n == 1 || n%100 == 0 {
		e.log.Warn("heals: treatment refused", "reason", reason, "why", why, "refused", n)
	}
	return rejected(env, step, reason)
}

// undelivered rolls back, locally, an applied step whose result never
// reached the healer (its session ended first): the healer can't roll it
// back without the undo_ref, so it marks the step unknown and freezes the
// patient. The rollback runs like one from the healer, one step at a time
// and within the deadline, and uses up the undo; with the kill switch on
// nothing runs. A remedy that overran (FAILED, with an undo_ref) is rolled
// back too if it completes. Several results are rolled back together, under
// one hold of the lock, newest apply first: each undo restores the state
// its apply found, so the oldest must be undone last. One with a newer apply
// outside the batch (a step of a later session that ran first), or one that
// started after it and overran (it may still complete), is not rolled back,
// only logged: its undo would revert that apply too. Nor is one older than a
// step of the batch that wasn't rolled back (forward-only, or its rollback
// failed): that step's effect stays.
func (e *executor) undelivered(results ...*healsv1.TreatmentResult) {
	e.mu.Lock()
	defer e.mu.Unlock()
	var refs []string
	for _, res := range results {
		if o := res.GetOutcome(); o != healsv1.Outcome_OUTCOME_APPLIED && o != healsv1.Outcome_OUTCOME_FAILED {
			continue
		}
		ref := res.GetUndoRef()
		if l, ok := e.late[ref]; ok {
			l.undelivered = true
			e.late[ref] = l
			e.log.Warn("heals: undelivered step overran; rolled back if it completes", "undo_ref", link.LogString(ref))
			continue
		}
		if _, ok := e.undo[ref]; !ok && res.GetOutcome() == healsv1.Outcome_OUTCOME_FAILED {
			continue // failed outright, or a rollback: nothing to undo
		}
		refs = append(refs, ref)
	}
	// Newest first; a ref no longer kept (it can't be rolled back) sorts
	// last, and rollBackLocally logs it.
	sort.SliceStable(refs, func(i, j int) bool { return e.undo[refs[i]].seq > e.undo[refs[j]].seq })
	stays := false // a newer step of the batch was not rolled back
	for i, ref := range refs {
		switch u, ok := e.undo[ref]; {
		case stays:
			e.log.Warn("heals: undelivered step not rolled back: a newer one stays applied", "undo_ref", link.LogString(ref))
		// An apply that isn't the newest change, but for the newer ones in
		// this batch, is left alone: another change came after it (a step of
		// a later session that got the lock first, one that overran, or the
		// healer's rollback of an older step), and its undo would bring back
		// the state from before it under that change. Every change counts, by
		// its seq, whether or not its undo is still kept.
		case ok && e.undoSeq-u.seq > uint64(i):
			e.log.Warn("heals: undelivered step not rolled back: a later step was applied or rolled back after it", "undo_ref", link.LogString(ref))
			stays = true
		case ok && e.lateSince(u.seq):
			e.log.Warn("heals: undelivered step not rolled back: a later step that overran may still complete", "undo_ref", link.LogString(ref))
			stays = true
		default:
			stays = !e.rollBackLocally(ref)
		}
	}
}

// lateSince says whether an apply that started once seq was kept overran
// and may still complete. Called with e.mu held.
func (e *executor) lateSince(seq uint64) bool {
	for _, l := range e.late {
		if l.start >= seq {
			return true
		}
	}
	return false
}

// rollBackLocally runs the rollback of the undo kept under ref, and says
// whether it rolled the step back. Called with e.mu held.
func (e *executor) rollBackLocally(ref string) bool {
	u, ok := e.undo[ref]
	r := e.remedies[u.remedy]
	switch {
	case !ok || r.Rollback == nil:
		e.log.Warn("heals: undelivered step can't be rolled back here", "undo_ref", link.LogString(ref))
		return false
	case e.kill.Load():
		e.log.Warn("heals: undelivered step not rolled back: the kill switch is on", "undo_ref", link.LogString(ref))
		return false
	}
	delete(e.undo, ref)
	ctx, cancel := context.WithTimeout(context.Background(), e.timeout)
	defer cancel()
	if err := safe(ctx, func(ctx context.Context) error { return r.Rollback(ctx, u.undo) }); err != nil {
		e.log.Warn("heals: undelivered step: local rollback failed", "undo_ref", link.LogString(ref), "remedy", link.LogString(u.remedy), "err", short(err))
		return false
	}
	e.log.Warn("heals: undelivered step rolled back locally", "undo_ref", link.LogString(ref), "remedy", link.LogString(u.remedy))
	return true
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
	// A remedy that has started runs to its end or its deadline, even if its
	// session ends meanwhile: its result is then undelivered, and rolled back.
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), e.timeout)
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
			// A change too: an older step undone under a newer one changes
			// the state the newer one's undo would restore.
			e.undoSeq++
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
			// Its own seq: another apply that overruns after it, with
			// nothing kept between, is still later.
			e.undoSeq++
			e.late[ref] = lateApply{start: e.undoSeq}
			res.Outcome, res.UndoRef = healsv1.Outcome_OUTCOME_FAILED, ref
			res.Detail = "overran deadline; if it still completes, undo_ref " + ref + " rolls it back"
		case errors.Is(err, context.DeadlineExceeded) || errors.Is(err, context.Canceled):
			// Stopped at its deadline (the context's, or one of its own):
			// it didn't finish, and what it did before may stay. A change,
			// so no older step is rolled back here over it.
			e.undoSeq++
			res.Outcome, res.Detail = healsv1.Outcome_OUTCOME_FAILED, short(err)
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
// (and was reported FAILED), so the healer can still roll it back. One whose
// result was undelivered is rolled back here instead, unless anything changed
// since it started (a step of a later session that ran while it overran,
// another that overran, or a rollback the healer asked for): its undo would
// then revert that change too, so it is kept and logged. It is kept under the
// seq it overran with, so undelivered takes those changes as later too.
func (e *executor) keepLate(ref, remedy string, undo any) {
	e.mu.Lock()
	defer e.mu.Unlock()
	l, ok := e.late[ref]
	delete(e.late, ref)
	if !ok {
		e.keepUndo(ref, remedy, undo)
		return
	}
	later := e.undoSeq != l.start
	e.keepUndoAs(ref, remedy, undo, l.start)
	switch {
	case l.undelivered && later:
		e.log.Warn("heals: undelivered step not rolled back: a later step was applied or rolled back after it", "undo_ref", link.LogString(ref))
		return
	case l.undelivered:
		e.rollBackLocally(ref)
		return
	}
	e.log.Warn("remedy completed after its deadline; its undo is kept", "remedy", link.LogString(remedy), "undo_ref", link.LogString(ref))
}

// keepUndo stores the undo of a new apply under ref, the newest. Called with
// e.mu held.
func (e *executor) keepUndo(ref, remedy string, undo any) {
	e.undoSeq++
	e.keepUndoAs(ref, remedy, undo, e.undoSeq)
}

// keepUndoAs stores an undo under ref with a given seq, first forgetting the
// oldest entries past maxUndo. Called with e.mu held.
func (e *executor) keepUndoAs(ref, remedy string, undo any, seq uint64) {
	for len(e.undo) >= e.maxUndo {
		oldest, seq := "", uint64(0)
		for r, u := range e.undo {
			if oldest == "" || u.seq < seq {
				oldest, seq = r, u.seq
			}
		}
		delete(e.undo, oldest)
	}
	e.undo[ref] = undoEntry{remedy: remedy, undo: undo, at: e.mono(), seq: seq}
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
		// Not verified: only its label is read, never its params.
		id, index := link.Label(env.GetPayload())
		step = &healsv1.TreatmentStep{TreatmentId: id, StepIndex: index}
	}
	return &healsv1.TreatmentResult{
		TreatmentId: step.GetTreatmentId(), StepIndex: step.GetStepIndex(),
		Outcome: healsv1.Outcome_OUTCOME_REJECTED, RejectReason: admission.Wire(reason),
	}
}

func (e *executor) prune(mono time.Duration) {
	for n, seen := range e.nonces {
		if mono-seen.at > maxNonceAge {
			delete(e.nonces, n)
			if seen.expires.After(e.forgottenUntil) {
				e.forgottenUntil = seen.expires
			}
		}
	}
	e.recent = lastMinute(e.recent, mono)
	e.badSigs = lastMinute(e.badSigs, mono)
	for r, u := range e.undo {
		if mono-u.at >= undoTTL {
			delete(e.undo, r)
		}
	}
}

func lastMinute(ts []time.Duration, mono time.Duration) []time.Duration {
	kept := ts[:0]
	for _, t := range ts {
		if mono-t < time.Minute {
			kept = append(kept, t)
		}
	}
	return kept
}

func newRef() string {
	b := make([]byte, 16)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

// short is an error's text for a result: fmt renders it, so an Error
// method that panics gives a marked text instead of taking the service down.
func short(err error) string {
	return cut(fmt.Sprint(err), 200)
}
