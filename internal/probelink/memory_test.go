package probelink

import (
	"runtime"
	"testing"

	healsv1 "github.com/heals-dev/sdk-go/internal/healsv1"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/structpb"
)

// The buffer holds signals encoded: a signal of compact data (a long list
// of booleans) takes many times its encoded size once decoded, so a full
// buffer of them would hold far more than MaxBuffer*MaxSignalBytes.
func TestTheBufferHoldsSignalsEncoded(t *testing.T) {
	list := make([]*structpb.Value, 15000)
	for i := range list {
		list[i] = structpb.NewBoolValue(true)
	}
	data := &structpb.Struct{Fields: map[string]*structpb.Value{"l": structpb.NewListValue(&structpb.ListValue{Values: list})}}
	one := &healsv1.Signal{Id: "x", Data: data}
	if n := proto.Size(one); n > MaxSignalBytes {
		t.Fatalf("test signal is %d bytes encoded", n)
	}
	cfg := testConfig("unused")
	cfg.MaxBuffer = 100
	l := New(cfg)

	var before, after runtime.MemStats
	runtime.GC()
	runtime.ReadMemStats(&before)
	for range 100 {
		l.Enqueue(proto.Clone(one).(*healsv1.Signal))
	}
	runtime.GC()
	runtime.ReadMemStats(&after)
	held := int64(after.HeapAlloc) - int64(before.HeapAlloc)
	if limit := int64(3 * 100 * MaxSignalBytes); held > limit {
		t.Fatalf("100 buffered signals hold %d MiB, over %d MiB", held>>20, limit>>20)
	}
	if l.Stats().Buffered != 100 {
		t.Fatalf("buffered %d", l.Stats().Buffered)
	}
	runtime.KeepAlive(l)
}
