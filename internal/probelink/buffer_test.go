package probelink

import (
	"fmt"
	"testing"

	healsv1 "github.com/heals-dev/sdk-go/internal/healsv1"
)

func printed(id, fp string) *healsv1.Signal {
	return &healsv1.Signal{Id: id, Patient: "checkout", Fingerprint: fp}
}

func ids(batch []*healsv1.Signal) []string {
	var out []string
	for _, s := range batch {
		out = append(out, s.GetId())
	}
	return out
}

// A flood of one signal pushes out its own repeats, not the other
// incidents waiting in the buffer.
func TestAFloodOfOneSignalDoesNotEvictOthers(t *testing.T) {
	l := New(Config{Addr: "x", Patient: "checkout", MaxBuffer: 10, Log: quiet()})
	l.Enqueue(printed("critical", "fp-critical"))
	l.Enqueue(printed("other", "fp-other"))
	for i := range 100 {
		l.Enqueue(printed(fmt.Sprint("noise-", i), "fp-noise"))
	}
	if st := l.Stats(); st.Buffered != 10 || st.Dropped != 92 {
		t.Fatalf("buffered %d, dropped %d", st.Buffered, st.Dropped)
	}
	got := ids(must(l.take(100)))
	want := []string{"critical", "other", "noise-92", "noise-93", "noise-94", "noise-95", "noise-96", "noise-97", "noise-98", "noise-99"}
	if fmt.Sprint(got) != fmt.Sprint(want) {
		t.Fatalf("kept %v, want %v", got, want)
	}
	if len(l.perPrint) != 0 {
		t.Fatalf("counts left after the buffer emptied: %v", l.perPrint)
	}
}

// Signals all of their own fingerprint are dropped oldest first, as before;
// so is a batch put back past the bound.
func TestDistinctSignalsAreDroppedOldestFirst(t *testing.T) {
	l := New(Config{Addr: "x", Patient: "checkout", MaxBuffer: 3, Log: quiet()})
	for i := range 5 {
		l.Enqueue(printed(fmt.Sprint(i), fmt.Sprint("fp-", i)))
	}
	batch, _ := l.take(2)
	if fmt.Sprint(ids(batch)) != "[2 3]" {
		t.Fatalf("took %v", ids(batch))
	}
	l.Enqueue(printed("5", "fp-5"))
	l.Enqueue(printed("6", "fp-6"))
	l.putBack(batch, 0)
	got, dropped := l.take(10)
	if fmt.Sprint(ids(got)) != "[4 5 6]" || dropped != 2 {
		t.Fatalf("kept %v, dropped %d", ids(got), dropped)
	}
}

// A flood whose subject varies (each signal its own fingerprint) pushes out
// signals of its own kind and source, not other incidents waiting.
func TestAFloodWithVaryingSubjectsDoesNotEvictOthers(t *testing.T) {
	l := New(Config{Addr: "x", Patient: "checkout", MaxBuffer: 10, Log: quiet()})
	sig := func(id, kind, source string) *healsv1.Signal {
		return &healsv1.Signal{Id: id, Patient: "checkout", Type: kind, Source: source, Fingerprint: id}
	}
	l.Enqueue(sig("critical", "heals.signal.crash", "payments"))
	l.Enqueue(sig("other", "heals.signal.error", "orders"))
	l.Enqueue(sig("same-source", "heals.signal.error", "api"))
	for i := range 100 {
		l.Enqueue(sig(fmt.Sprint("noise-", i), "heals.signal.crash", "api"))
	}
	if st := l.Stats(); st.Buffered != 10 || st.Dropped != 93 {
		t.Fatalf("buffered %d, dropped %d", st.Buffered, st.Dropped)
	}
	got := ids(must(l.take(100)))
	want := []string{"critical", "other", "same-source", "noise-93", "noise-94", "noise-95", "noise-96", "noise-97", "noise-98", "noise-99"}
	if fmt.Sprint(got) != fmt.Sprint(want) {
		t.Fatalf("kept %v, want %v", got, want)
	}
	if len(l.perPrint) != 0 || len(l.perSource) != 0 {
		t.Fatalf("counts left after the buffer emptied: %v %v", l.perPrint, l.perSource)
	}
}

func must(batch []*healsv1.Signal, _ uint64) []*healsv1.Signal { return batch }
