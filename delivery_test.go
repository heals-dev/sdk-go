package heals

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"math"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/heals-dev/sdk-go/internal/admission"
	healsv1 "github.com/heals-dev/sdk-go/internal/healsv1"
	link "github.com/heals-dev/sdk-go/internal/probelink"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/structpb"
)

func bumpExecutor(t *testing.T, key healerKey, c *counter, apply func(context.Context, map[string]any) (any, error), log *slog.Logger) *executor {
	t.Helper()
	keys, err := admission.ReadPinned(key.file)
	if err != nil {
		t.Fatal(err)
	}
	if log == nil {
		log = slog.New(slog.NewTextHandler(io.Discard, nil))
	}
	remedies := map[string]Remedy{"bump": {Name: "bump", Description: "x", Reversibility: Reversible,
		Apply: apply,
		Rollback: func(_ context.Context, undo any) error {
			c.mu.Lock()
			defer c.mu.Unlock()
			c.n -= undo.(int)
			return nil
		}}}
	return newExecutor(Config{Patient: "checkout", RemedyTimeout: 100 * time.Millisecond, Log: log}, keys, remedies)
}

func bumpBy(c *counter) func(context.Context, map[string]any) (any, error) {
	return func(context.Context, map[string]any) (any, error) {
		c.mu.Lock()
		defer c.mu.Unlock()
		c.n += 2
		return 2, nil
	}
}

// An applied step whose result never reached the healer is rolled back
// here: the healer can't, without its undo_ref.
func TestAnUndeliveredAppliedStepIsRolledBackLocally(t *testing.T) {
	key := newKey(t)
	c := &counter{}
	e := bumpExecutor(t, key, c, bumpBy(c), nil)
	res := e.handle(context.Background(), "checkout", "s", key.treatment(t, nil).GetTreatment().GetEnvelope())
	if res.GetOutcome() != healsv1.Outcome_OUTCOME_APPLIED || c.get() != 2 {
		t.Fatalf("apply: %v, count %d", res, c.get())
	}
	e.undelivered(res)
	if c.get() != 0 {
		t.Fatalf("count %d after an undelivered apply, want it rolled back", c.get())
	}
	// The undo is used up: the healer can't roll it back a second time.
	if _, ok := e.undo[res.GetUndoRef()]; ok {
		t.Fatal("the undo is still kept")
	}

	// With the kill switch on nothing runs, a local rollback included.
	res = e.handle(context.Background(), "checkout", "s", key.treatment(t, nil).GetTreatment().GetEnvelope())
	e.setKillSwitch(true)
	e.undelivered(res)
	if c.get() != 2 {
		t.Fatalf("count %d: rolled back with the kill switch on", c.get())
	}
}

// A remedy that overran is reported FAILED with an undo_ref; when that
// result is undelivered, the remedy is rolled back as soon as it completes.
func TestAnUndeliveredLateRemedyIsRolledBackWhenItCompletes(t *testing.T) {
	key := newKey(t)
	c := &counter{}
	release := make(chan struct{})
	slow := func(ctx context.Context, p map[string]any) (any, error) {
		<-release
		return bumpBy(c)(ctx, p)
	}
	e := bumpExecutor(t, key, c, slow, nil)
	res := e.handle(context.Background(), "checkout", "s", key.treatment(t, nil).GetTreatment().GetEnvelope())
	if res.GetOutcome() != healsv1.Outcome_OUTCOME_FAILED || res.GetUndoRef() == "" {
		t.Fatalf("overrun: %v", res)
	}
	e.undelivered(res)
	close(release)
	waitFor(t, func() bool {
		e.mu.Lock()
		defer e.mu.Unlock()
		return len(e.late) == 0
	})
	if c.get() != 0 {
		t.Fatalf("count %d: the late remedy was kept, not rolled back", c.get())
	}
}

// A remedy that started runs to its end even if its session ends
// meanwhile: its result is then undelivered and rolled back, not cut short.
func TestARunningRemedyIsNotCancelledWithItsSession(t *testing.T) {
	key := newKey(t)
	c := &counter{}
	sctx, end := context.WithCancel(context.Background())
	started := make(chan struct{})
	apply := func(ctx context.Context, p map[string]any) (any, error) {
		close(started)
		time.Sleep(30 * time.Millisecond)
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		return bumpBy(c)(ctx, p)
	}
	e := bumpExecutor(t, key, c, apply, nil)
	go func() { <-started; end() }()
	res := e.handle(sctx, "checkout", "s", key.treatment(t, nil).GetTreatment().GetEnvelope())
	if res.GetOutcome() != healsv1.Outcome_OUTCOME_APPLIED {
		t.Fatalf("a remedy whose session ended while it ran: %v", res)
	}
}

// logLines counts log records by message.
type logLines struct {
	mu sync.Mutex
	n  map[string]int
}

func (l *logLines) Enabled(context.Context, slog.Level) bool { return true }
func (l *logLines) WithAttrs([]slog.Attr) slog.Handler       { return l }
func (l *logLines) WithGroup(string) slog.Handler            { return l }
func (l *logLines) Handle(_ context.Context, r slog.Record) error {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.n[r.Message]++
	return nil
}

// Refusals are logged sampled, and past maxBadSignatures bad signatures in
// a minute a step is refused before its signature is checked.
func TestRefusalsAreSampledAndBadSignaturesBounded(t *testing.T) {
	key, other := newKey(t), newKey(t)
	c := &counter{}
	lines := &logLines{n: map[string]int{}}
	e := bumpExecutor(t, key, c, bumpBy(c), slog.New(lines))
	now := time.Now()
	fakeClocks(e, &now, &now)

	forged := other.treatment(t, nil).GetTreatment().GetEnvelope()
	for i := range 150 {
		r := e.handle(context.Background(), "checkout", "s", forged)
		want := healsv1.RejectReason_REJECT_REASON_BAD_SIGNATURE
		if i >= maxBadSignatures {
			want = healsv1.RejectReason_REJECT_REASON_RATE_LIMITED
		}
		if r.GetRejectReason() != want {
			t.Fatalf("step %d: %v, want %v", i, r.GetRejectReason(), want)
		}
	}
	if n := lines.n["heals: treatment refused"]; n != 2 {
		t.Fatalf("%d refusal lines for 150 refusals, want 2 (the 1st and the 100th)", n)
	}
	// Even a good step waits for the minute to pass.
	if r := e.handle(context.Background(), "checkout", "s", key.treatment(t, nil).GetTreatment().GetEnvelope()); r.GetRejectReason() != healsv1.RejectReason_REJECT_REASON_RATE_LIMITED {
		t.Fatalf("good step during the flood: %v", r)
	}
	now = now.Add(time.Minute + time.Second)
	if r := e.handle(context.Background(), "checkout", "s", key.treatment(t, nil).GetTreatment().GetEnvelope()); r.GetOutcome() != healsv1.Outcome_OUTCOME_APPLIED {
		t.Fatalf("good step a minute later: %v", r)
	}
}

type panickyErr struct{}

func (panickyErr) Error() string { panic("no text") }

// A remedy error whose text can't be rendered is still a failure, never a
// crash of the service.
func TestAnErrorWhoseTextPanicsIsAFailure(t *testing.T) {
	key := newKey(t)
	c := &counter{}
	e := bumpExecutor(t, key, c, func(context.Context, map[string]any) (any, error) { return nil, panickyErr{} }, nil)
	res := e.handle(context.Background(), "checkout", "s", key.treatment(t, nil).GetTreatment().GetEnvelope())
	if res.GetOutcome() != healsv1.Outcome_OUTCOME_FAILED || !strings.Contains(res.GetDetail(), "PANIC") {
		t.Fatalf("got %v", res)
	}
	// Crash renders the error the same way: the caller's error handler
	// doesn't panic either.
	p, err := New(Config{Patient: "checkout", Healer: "127.0.0.1:1"})
	if err != nil {
		t.Fatal(err)
	}
	_ = p.Crash("worker", "orders", panickyErr{})
}

// NUL never goes out in signal text, keys included, and data nests at most
// MaxDataDepth levels.
func TestSignalTextHasNoNULAndDataIsBoundedInDepth(t *testing.T) {
	p, err := New(Config{Patient: "checkout", Healer: "127.0.0.1:1"})
	if err != nil {
		t.Fatal(err)
	}
	w, err := p.wire(Signal{Kind: "crash\x00", Source: "w\x00", Subject: "s\x00",
		Data: map[string]any{"k\x00": "v\x00", "l": []any{"a\x00", map[string]any{"b": "c\x00"}}}})
	if err != nil {
		t.Fatal(err)
	}
	text := w.String()
	if strings.Contains(text, "\x00") || strings.Contains(text, `\x00`) || strings.Contains(text, `\000`) {
		t.Fatalf("NUL in %s", text)
	}
	if w.GetSubject() != "s�" || w.GetData().GetFields()["k�"].GetStringValue() != "v�" {
		t.Fatalf("subject %q data %v", w.GetSubject(), w.GetData())
	}

	nest := func(levels int) map[string]any {
		m := map[string]any{"leaf": 1}
		for range levels - 1 {
			m = map[string]any{"in": m}
		}
		return m
	}
	if _, err := p.wire(Signal{Kind: "k", Source: "s", Data: nest(MaxDataDepth)}); err != nil {
		t.Fatalf("data %d levels deep: %v", MaxDataDepth, err)
	}
	if _, err := p.wire(Signal{Kind: "k", Source: "s", Data: nest(MaxDataDepth + 1)}); err == nil {
		t.Fatalf("data %d levels deep was taken", MaxDataDepth+1)
	}
	list := map[string]any{"l": []any{}}
	cur := list
	for range MaxDataDepth - 1 {
		next := map[string]any{"l": []any{}}
		cur["l"] = []any{next}
		cur = next
	}
	if _, err := p.wire(Signal{Kind: "k", Source: "s", Data: list}); err == nil {
		t.Fatalf("lists past the depth were taken: %v", err)
	}
}

// Bytes that are not UTF-8 in signal data, keys or strings at any depth,
// become U+FFFD: the signal is cleaned, not lost. Numbers that are not
// finite become the strings protobuf's JSON gives them.
func TestSignalDataIsCleanedNotRefused(t *testing.T) {
	p, err := New(Config{Patient: "checkout", Healer: "127.0.0.1:1"})
	if err != nil {
		t.Fatal(err)
	}
	w, err := p.wire(Signal{Kind: "k", Source: "s", Data: map[string]any{
		"bad\xff": "v\xfe", "l": []any{"x\xff", map[string]any{"k\xff": "y"}},
		"nan": math.NaN(), "inf": math.Inf(1), "ninf": float32(math.Inf(-1)), "n": json.Number("1e999"), "ok": 1.5,
	}})
	if err != nil {
		t.Fatalf("data with bad bytes was refused: %v", err)
	}
	f := w.GetData().GetFields()
	if f["bad�"].GetStringValue() != "v�" {
		t.Fatalf("data: %v", w.GetData())
	}
	l := f["l"].GetListValue().GetValues()
	if l[0].GetStringValue() != "x�" || l[1].GetStructValue().GetFields()["k�"].GetStringValue() != "y" {
		t.Fatalf("list: %v", l)
	}
	for k, want := range map[string]string{"nan": "NaN", "inf": "Infinity", "ninf": "-Infinity", "n": "Infinity"} {
		if got := f[k].GetStringValue(); got != want {
			t.Fatalf("%s: %v, want %q", k, f[k], want)
		}
	}
	if f["ok"].GetNumberValue() != 1.5 {
		t.Fatalf("ok: %v", f["ok"])
	}
}

// Signal data surely too large to send is dropped and counted before it is
// copied or converted, so a huge input costs the caller little; data just
// under the limit still goes.
func TestHugeSignalDataIsDroppedBeforeItIsConverted(t *testing.T) {
	p, err := New(Config{Patient: "checkout", Healer: "127.0.0.1:1"})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	p.Start(ctx)
	huge := map[string]any{"l": make([]any, 1_000_000)}
	allocs := testing.AllocsPerRun(1, func() {
		if err := p.Signal(Signal{Kind: "log", Source: "w", Data: huge}); err != nil {
			t.Fatal(err)
		}
	})
	if allocs > 1000 {
		t.Fatalf("%v allocations for a signal that is dropped", allocs)
	}
	if st := p.link.Stats(); st.Dropped != 2 || st.Buffered != 0 {
		t.Fatalf("dropped %d, buffered %d", st.Dropped, st.Buffered)
	}
	near := map[string]any{"s": strings.Repeat("x", 60<<10), "l": make([]any, 500)}
	if w, err := p.wire(Signal{Kind: "log", Source: "w", Data: near}); err != nil || proto.Size(w) > link.MaxSignalBytes {
		t.Fatalf("data under the limit: %v", err)
	}
}

// allocated is the bytes f allocates.
func allocated(f func()) uint64 {
	var before, after runtime.MemStats
	runtime.GC()
	runtime.ReadMemStats(&before)
	f()
	runtime.ReadMemStats(&after)
	return after.TotalAlloc - before.TotalAlloc
}

// A huge map, []byte value, kind, source or subject is charged to the
// signal's budget before it is copied: the signal is dropped having cost
// far less than its size.
func TestEveryPartOfASignalIsChargedBeforeItIsCopied(t *testing.T) {
	p, err := New(Config{Patient: "checkout", Healer: "127.0.0.1:1"})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	p.Start(ctx)
	bigMap := make(map[string]any, 200_000)
	for i := range 200_000 {
		bigMap[strconv.Itoa(i)] = nil
	}
	big := strings.Repeat("x", 8<<20)
	for name, s := range map[string]Signal{
		"map":     {Kind: "log", Source: "w", Data: map[string]any{"m": bigMap}},
		"bytes":   {Kind: "log", Source: "w", Data: map[string]any{"b": []byte(big)}},
		"kind":    {Kind: big, Source: "w"},
		"source":  {Kind: "log", Source: big},
		"subject": {Kind: "log", Source: "w", Subject: big},
	} {
		dropped := p.link.Stats().Dropped
		if n := allocated(func() {
			if err := p.Signal(s); err != nil {
				t.Fatal(err)
			}
		}); n > 1<<20 {
			t.Fatalf("%s: %d bytes allocated for a signal that is dropped", name, n)
		}
		if p.link.Stats().Dropped != dropped+1 {
			t.Fatalf("%s: not dropped", name)
		}
	}
	// []byte under the limit goes as structpb would send it, base64.
	w, err := p.wire(Signal{Kind: "log", Source: "w", Data: map[string]any{"b": []byte{1, 2, 3}}})
	if err != nil || w.GetData().GetFields()["b"].GetStringValue() != "AQID" {
		t.Fatalf("bytes: %v %v", w.GetData(), err)
	}
}

// A Signal.At a protobuf Timestamp can't hold (outside years 1 to 9999)
// goes as the time it is reported.
func TestAnOutOfRangeSignalTimeGoesAsNow(t *testing.T) {
	p, err := New(Config{Patient: "checkout", Healer: "127.0.0.1:1"})
	if err != nil {
		t.Fatal(err)
	}
	for _, at := range []time.Time{time.Date(10000, 1, 1, 0, 0, 0, 0, time.UTC), time.Date(0, 1, 1, 0, 0, 0, 0, time.UTC).Add(-time.Hour)} {
		before := time.Now().Add(-time.Second)
		w, err := p.wire(Signal{Kind: "k", Source: "s", At: at})
		if err != nil {
			t.Fatal(err)
		}
		if w.GetTime().CheckValid() != nil || w.GetTime().AsTime().Before(before) {
			t.Fatalf("%v went as %v", at, w.GetTime())
		}
	}
	fine := time.Date(2020, 1, 2, 3, 4, 5, 0, time.UTC)
	if w, _ := p.wire(Signal{Kind: "k", Source: "s", At: fine}); !w.GetTime().AsTime().Equal(fine) {
		t.Fatalf("a valid time went as %v", w.GetTime())
	}
}

// Undelivered steps handed on together are rolled back newest first: each
// undo restores the state its apply found, so undoing the oldest first would
// leave the state the oldest step made.
func TestUndeliveredStepsAreRolledBackNewestFirst(t *testing.T) {
	key := newKey(t)
	keys, err := admission.ReadPinned(key.file)
	if err != nil {
		t.Fatal(err)
	}
	var mu sync.Mutex
	state := 0.0
	remedies := map[string]Remedy{
		"set": {Name: "set", Description: "x",
			Apply: func(_ context.Context, p map[string]any) (any, error) {
				mu.Lock()
				defer mu.Unlock()
				was := state
				state = p["to"].(float64)
				return was, nil
			},
			Rollback: func(_ context.Context, undo any) error {
				mu.Lock()
				defer mu.Unlock()
				state = undo.(float64)
				return nil
			}},
	}
	e := newExecutor(Config{Patient: "checkout", RemedyTimeout: time.Second, Log: slog.New(slog.NewTextHandler(io.Discard, nil))}, keys, remedies)
	set := func(to float64) *healsv1.TreatmentResult {
		env := key.treatment(t, func(s *healsv1.TreatmentStep) {
			s.Remedy = "set"
			s.Params, _ = structpb.NewStruct(map[string]any{"to": to})
		}).GetTreatment().GetEnvelope()
		r := e.handle(context.Background(), "checkout", "s", env)
		if r.GetOutcome() != healsv1.Outcome_OUTCOME_APPLIED {
			t.Fatalf("set %v: %v", to, r)
		}
		return r
	}
	a, b := set(1), set(2)
	e.undelivered(a, b)
	if state != 0 {
		t.Fatalf("state %v after rolling back both, want 0", state)
	}
}

// An undelivered apply is not rolled back once a later step was applied
// after it (a step of the next session that got the executor first): its
// undo would bring back the state from before it, under the later apply.
// A batch whose own steps are the newest is rolled back as before.
func TestAnUndeliveredStepIsNotRolledBackUnderALaterApply(t *testing.T) {
	key := newKey(t)
	keys, err := admission.ReadPinned(key.file)
	if err != nil {
		t.Fatal(err)
	}
	state := 0.0
	remedies := map[string]Remedy{
		"set": {Name: "set", Description: "x",
			Apply: func(_ context.Context, p map[string]any) (any, error) {
				was := state
				state = p["to"].(float64)
				return was, nil
			},
			Rollback: func(_ context.Context, undo any) error { state = undo.(float64); return nil }},
	}
	e := newExecutor(Config{Patient: "checkout", RemedyTimeout: time.Second, Log: slog.New(slog.NewTextHandler(io.Discard, nil))}, keys, remedies)
	set := func(session string, to float64) *healsv1.TreatmentResult {
		env := key.treatment(t, func(s *healsv1.TreatmentStep) {
			s.Remedy, s.SessionId = "set", session
			s.Params, _ = structpb.NewStruct(map[string]any{"to": to})
		}).GetTreatment().GetEnvelope()
		r := e.handle(context.Background(), "checkout", session, env)
		if r.GetOutcome() != healsv1.Outcome_OUTCOME_APPLIED {
			t.Fatalf("set %v: %v", to, r)
		}
		return r
	}
	a1, a2 := set("old", 1), set("old", 2)
	b := set("new", 3)
	e.undelivered(a1, a2)
	if state != 3 {
		t.Fatalf("state %v: the old session's steps were rolled back under the new one's", state)
	}
	// The new session's step, the newest, is still rolled back if undelivered.
	e.undelivered(b)
	if state != 2 {
		t.Fatalf("state %v after rolling back the newest, want 2", state)
	}
}

// lateSetter is an executor with a remedy "set" whose apply reads the state
// at once and, for to == 1, writes it only once release is closed (after its
// deadline), so it lands after a later step.
func lateSetter(t *testing.T, key healerKey, release chan struct{}) (*executor, func() float64, func(string, float64) *healsv1.TreatmentResult) {
	t.Helper()
	keys, err := admission.ReadPinned(key.file)
	if err != nil {
		t.Fatal(err)
	}
	var mu sync.Mutex
	state := 0.0
	remedies := map[string]Remedy{
		"set": {Name: "set", Description: "x",
			Apply: func(_ context.Context, p map[string]any) (any, error) {
				mu.Lock()
				was := state
				mu.Unlock()
				if p["to"].(float64) == 1 {
					<-release
				}
				mu.Lock()
				defer mu.Unlock()
				state = p["to"].(float64)
				return was, nil
			},
			Rollback: func(_ context.Context, undo any) error {
				mu.Lock()
				defer mu.Unlock()
				state = undo.(float64)
				return nil
			}},
	}
	e := newExecutor(Config{Patient: "checkout", RemedyTimeout: 50 * time.Millisecond, Log: slog.New(slog.NewTextHandler(io.Discard, nil))}, keys, remedies)
	get := func() float64 {
		mu.Lock()
		defer mu.Unlock()
		return state
	}
	set := func(session string, to float64) *healsv1.TreatmentResult {
		env := key.treatment(t, func(s *healsv1.TreatmentStep) {
			s.Remedy, s.SessionId = "set", session
			s.Params, _ = structpb.NewStruct(map[string]any{"to": to})
		}).GetTreatment().GetEnvelope()
		return e.handle(context.Background(), "checkout", session, env)
	}
	return e, get, set
}

func landed(t *testing.T, e *executor) {
	t.Helper()
	waitFor(t, func() bool {
		e.mu.Lock()
		defer e.mu.Unlock()
		return len(e.late) == 0
	})
}

// A remedy that overran, whose result was undelivered, is not rolled back
// when it lands if a later step was applied while it overran: its undo
// would bring back the state from before both, reverting the later step.
func TestALateUndeliveredStepIsNotRolledBackOverALaterApply(t *testing.T) {
	key := newKey(t)
	release := make(chan struct{})
	e, state, set := lateSetter(t, key, release)
	a := set("old", 1)
	if a.GetOutcome() != healsv1.Outcome_OUTCOME_FAILED || a.GetUndoRef() == "" {
		t.Fatalf("overrun: %v", a)
	}
	e.undelivered(a)
	if b := set("new", 3); b.GetOutcome() != healsv1.Outcome_OUTCOME_APPLIED {
		t.Fatalf("later step: %v", b)
	}
	close(release)
	landed(t, e)
	if state() == 0 {
		t.Fatal("the late step's undo ran over the later step")
	}
	e.mu.Lock()
	_, kept := e.undo[a.GetUndoRef()]
	e.mu.Unlock()
	if !kept {
		t.Fatal("the late step's undo was not kept for the healer")
	}
}

// The same when the late remedy lands before its result is handed on as
// undelivered: it is ordered by when it started, so the later step still
// counts as later.
func TestALateStepThatLandedFirstIsNotRolledBackOverALaterApply(t *testing.T) {
	key := newKey(t)
	release := make(chan struct{})
	e, state, set := lateSetter(t, key, release)
	a := set("old", 1)
	if a.GetOutcome() != healsv1.Outcome_OUTCOME_FAILED {
		t.Fatalf("overrun: %v", a)
	}
	if b := set("new", 3); b.GetOutcome() != healsv1.Outcome_OUTCOME_APPLIED {
		t.Fatalf("later step: %v", b)
	}
	close(release)
	landed(t, e)
	e.undelivered(a)
	if state() == 0 {
		t.Fatal("the late step's undo ran over the later step")
	}
}

// An undelivered step is not rolled back while a step that started after it
// overran and may still complete: that one runs on the state this one left,
// and is rolled back first, as it lands.
func TestAnUndeliveredStepIsNotRolledBackUnderALaterLateApply(t *testing.T) {
	key := newKey(t)
	release := make(chan struct{})
	e, state, set := lateSetter(t, key, release)
	x := set("s", 2)
	if x.GetOutcome() != healsv1.Outcome_OUTCOME_APPLIED {
		t.Fatalf("x: %v", x)
	}
	a := set("s", 1)
	if a.GetOutcome() != healsv1.Outcome_OUTCOME_FAILED || a.GetUndoRef() == "" {
		t.Fatalf("overrun: %v", a)
	}
	e.undelivered(x, a)
	e.mu.Lock()
	_, kept := e.undo[x.GetUndoRef()]
	e.mu.Unlock()
	if !kept {
		t.Fatal("rolled back while a later apply still ran")
	}
	close(release)
	landed(t, e)
	if state() != 2 {
		t.Fatalf("state %v, want 2: the late step rolled back to what x left", state())
	}
}

// Once a newer step handed on with it can't be rolled back (forward-only
// here), an older one is not rolled back under its effect.
func TestAnUndeliveredStepIsNotRolledBackUnderOneThatStays(t *testing.T) {
	key := newKey(t)
	keys, err := admission.ReadPinned(key.file)
	if err != nil {
		t.Fatal(err)
	}
	state := 0.0
	apply := func(_ context.Context, p map[string]any) (any, error) {
		was := state
		state = p["to"].(float64)
		return was, nil
	}
	remedies := map[string]Remedy{
		"set": {Name: "set", Description: "x", Apply: apply,
			Rollback: func(_ context.Context, undo any) error { state = undo.(float64); return nil }},
		"force": {Name: "force", Description: "x", Apply: apply},
	}
	e := newExecutor(Config{Patient: "checkout", RemedyTimeout: time.Second, Log: slog.New(slog.NewTextHandler(io.Discard, nil))}, keys, remedies)
	run := func(remedy string, to float64) *healsv1.TreatmentResult {
		env := key.treatment(t, func(s *healsv1.TreatmentStep) {
			s.Remedy = remedy
			s.Params, _ = structpb.NewStruct(map[string]any{"to": to})
		}).GetTreatment().GetEnvelope()
		r := e.handle(context.Background(), "checkout", "s", env)
		if r.GetOutcome() != healsv1.Outcome_OUTCOME_APPLIED {
			t.Fatalf("%s %v: %v", remedy, to, r)
		}
		return r
	}
	x, b := run("set", 1), run("force", 2)
	e.undelivered(x, b)
	if state != 2 {
		t.Fatalf("state %v: the forward-only step's effect was undone", state)
	}
	if _, kept := e.undo[x.GetUndoRef()]; !kept {
		t.Fatal("the older step's undo was used up")
	}
}

// A remedy that ends with a deadline error (stopped at the context's
// deadline, or at one of its own) did not finish, and may have changed the
// state before: an older undelivered step is not rolled back over it.
func TestAnUndeliveredStepIsNotRolledBackOverAStoppedApply(t *testing.T) {
	key := newKey(t)
	keys, err := admission.ReadPinned(key.file)
	if err != nil {
		t.Fatal(err)
	}
	state := 0.0
	remedies := map[string]Remedy{
		"set": {Name: "set", Description: "x",
			Apply: func(_ context.Context, p map[string]any) (any, error) {
				was := state
				state = p["to"].(float64)
				return was, nil
			},
			Rollback: func(_ context.Context, undo any) error { state = undo.(float64); return nil }},
		"stuck": {Name: "stuck", Description: "x",
			Apply: func(context.Context, map[string]any) (any, error) {
				state = 4
				return nil, fmt.Errorf("calling the service: %w", context.DeadlineExceeded)
			}},
	}
	e := newExecutor(Config{Patient: "checkout", RemedyTimeout: time.Second, Log: slog.New(slog.NewTextHandler(io.Discard, nil))}, keys, remedies)
	run := func(remedy string, to float64) *healsv1.TreatmentResult {
		env := key.treatment(t, func(s *healsv1.TreatmentStep) {
			s.Remedy = remedy
			s.Params, _ = structpb.NewStruct(map[string]any{"to": to})
		}).GetTreatment().GetEnvelope()
		return e.handle(context.Background(), "checkout", "s", env)
	}
	x := run("set", 1)
	f := run("stuck", 0)
	if f.GetOutcome() != healsv1.Outcome_OUTCOME_FAILED {
		t.Fatalf("stuck: %v", f)
	}
	e.undelivered(x, f)
	if state != 4 {
		t.Fatalf("state %v: the older step was undone over the stopped one", state)
	}
	if _, kept := e.undo[x.GetUndoRef()]; !kept {
		t.Fatal("the older step's undo was used up")
	}
}

// Two remedies that overran, with nothing kept between them: when the older,
// undelivered, lands while the newer still runs, it is not rolled back under
// the newer one; its undo is kept.
func TestALateUndeliveredStepIsNotRolledBackUnderALaterLateOne(t *testing.T) {
	key := newKey(t)
	keys, err := admission.ReadPinned(key.file)
	if err != nil {
		t.Fatal(err)
	}
	var mu sync.Mutex
	state := 0.0
	gates := []chan struct{}{make(chan struct{}), make(chan struct{})}
	remedies := map[string]Remedy{
		"slow": {Name: "slow", Description: "x",
			Apply: func(_ context.Context, p map[string]any) (any, error) {
				mu.Lock()
				was := state
				mu.Unlock()
				<-gates[int(p["gate"].(float64))]
				mu.Lock()
				defer mu.Unlock()
				state = p["to"].(float64)
				return was, nil
			},
			Rollback: func(_ context.Context, undo any) error {
				mu.Lock()
				defer mu.Unlock()
				state = undo.(float64)
				return nil
			}},
	}
	e := newExecutor(Config{Patient: "checkout", RemedyTimeout: 50 * time.Millisecond, Log: slog.New(slog.NewTextHandler(io.Discard, nil))}, keys, remedies)
	run := func(gate int, to float64) *healsv1.TreatmentResult {
		env := key.treatment(t, func(s *healsv1.TreatmentStep) {
			s.Remedy = "slow"
			s.Params, _ = structpb.NewStruct(map[string]any{"gate": float64(gate), "to": to})
		}).GetTreatment().GetEnvelope()
		r := e.handle(context.Background(), "checkout", "s", env)
		if r.GetOutcome() != healsv1.Outcome_OUTCOME_FAILED || r.GetUndoRef() == "" {
			t.Fatalf("overrun: %v", r)
		}
		return r
	}
	a := run(0, 1)
	run(1, 2)
	e.undelivered(a)
	close(gates[0])
	waitFor(t, func() bool {
		e.mu.Lock()
		defer e.mu.Unlock()
		return len(e.late) == 1
	})
	mu.Lock()
	got := state
	mu.Unlock()
	if got != 1 {
		t.Fatalf("state %v, want 1: the older late step was undone under the newer", got)
	}
	e.mu.Lock()
	_, kept := e.undo[a.GetUndoRef()]
	e.mu.Unlock()
	if !kept {
		t.Fatal("the older late step's undo was not kept")
	}
	close(gates[1])
	landed(t, e)
}

// The healer's rollback of an older step X, run after A applied, is a change
// too: A undelivered is then not rolled back here, which would bring X's
// effect back (A's undo restores the state X left). The same for a step that
// overran and lands after the rollback.
func TestAnUndeliveredStepIsNotRolledBackAfterAnOlderOneWas(t *testing.T) {
	key := newKey(t)
	release := make(chan struct{})
	e, state, set := lateSetter(t, key, release)
	rollback := func(ref string) {
		env := key.treatment(t, func(s *healsv1.TreatmentStep) {
			s.Remedy, s.SessionId = "set", "s"
			s.Action, s.UndoRef, s.Params = healsv1.Action_ACTION_ROLLBACK, ref, nil
		}).GetTreatment().GetEnvelope()
		if r := e.handle(context.Background(), "checkout", "s", env); r.GetOutcome() != healsv1.Outcome_OUTCOME_ROLLED_BACK {
			t.Fatalf("rollback: %v", r)
		}
	}
	x, a := set("s", 2), set("s", 3)
	rollback(x.GetUndoRef())
	if state() != 0 {
		t.Fatalf("state %v after the rollback of x, want 0", state())
	}
	e.undelivered(a)
	if state() != 0 {
		t.Fatalf("state %v: x's effect came back", state())
	}
	y := set("s", 5)
	late := set("s", 1)
	if late.GetOutcome() != healsv1.Outcome_OUTCOME_FAILED {
		t.Fatalf("overrun: %v", late)
	}
	e.undelivered(late)
	rollback(y.GetUndoRef())
	close(release)
	landed(t, e)
	if state() != 1 {
		t.Fatalf("state %v, want 1: y's effect came back", state())
	}
}
