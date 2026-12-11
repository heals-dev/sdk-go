package probelink

import (
	"context"
	"log/slog"
	"net"
	"strings"
	"sync"
	"testing"
	"time"

	healsv1 "github.com/heals-dev/sdk-go/internal/healsv1"
	"google.golang.org/grpc"
	"google.golang.org/protobuf/types/known/structpb"
)

// A signal over MaxSignalBytes is dropped and counted when it is enqueued:
// the buffer never holds it while the healer is unreachable.
func TestAnOversizedSignalIsDroppedWhenEnqueued(t *testing.T) {
	l := New(testConfig("127.0.0.1:1"))
	data, _ := structpb.NewStruct(map[string]any{"blob": strings.Repeat("x", MaxSignalBytes)})
	big := &healsv1.Signal{Id: "big", Patient: "checkout", Data: data}
	l.Enqueue(big)
	l.Enqueue(sig("small"))
	if s := l.Stats(); s.Buffered != 1 || s.Dropped != 1 {
		t.Fatalf("stats: %+v", s)
	}
	// The drop goes to the healer with the next batch.
	batch, dropped := l.take(10)
	if len(batch) != 1 || batch[0].GetId() != "small" || dropped != 1 {
		t.Fatalf("take: %v %d", batch, dropped)
	}
}

// stallHealer welcomes the probe and then never reads again, so its
// flow-control window stays shut once the probe has filled it.
type stallHealer struct {
	healsv1.UnimplementedProbeLinkServer
	hellos chan struct{}
}

func (h *stallHealer) Connect(stream grpc.BidiStreamingServer[healsv1.ProbeMessage, healsv1.HealerMessage]) error {
	msg, err := stream.Recv()
	if err != nil {
		return nil
	}
	h.hellos <- struct{}{}
	w := &healsv1.Welcome{SessionId: sessionFor(msg.GetHello(), "s"), MaxBatchSize: 100, HeartbeatSeconds: 60}
	_ = stream.Send(&healsv1.HealerMessage{Body: &healsv1.HealerMessage_Welcome{Welcome: w}})
	<-stream.Context().Done()
	return nil
}

// A healer that withholds HTTP/2 window can't wedge the link: the stalled
// send times out, the session ends, and the link reconnects.
func TestAStalledSendEndsTheSession(t *testing.T) {
	h := &stallHealer{hellos: make(chan struct{}, 8)}
	lis, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	// A fixed 64 KiB window (no BDP growth) that the healer never reopens.
	srv := grpc.NewServer(grpc.InitialWindowSize(1<<16), grpc.InitialConnWindowSize(1<<16))
	healsv1.RegisterProbeLinkServer(srv, h)
	go func() { _ = srv.Serve(lis) }()
	t.Cleanup(srv.Stop)

	cfg := testConfig(lis.Addr().String())
	cfg.SendTimeout = 200 * time.Millisecond
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	l := New(cfg)
	go l.Run(ctx)

	<-h.hellos
	data, _ := structpb.NewStruct(map[string]any{"blob": strings.Repeat("x", 30<<10)})
	// The first batch overruns the window; the next send waits for it.
	deadline := time.After(5 * time.Second)
	for {
		l.Enqueue(&healsv1.Signal{Id: "s", Patient: "checkout", Data: data})
		select {
		case <-h.hellos:
			return
		case <-deadline:
			t.Fatal("a stalled send wedged the link")
		case <-time.After(50 * time.Millisecond):
		}
	}
}

// records keeps every log record's attributes as given.
type records struct {
	mu    sync.Mutex
	attrs []map[string]slog.Value
}

func (r *records) Enabled(context.Context, slog.Level) bool { return true }
func (r *records) WithAttrs([]slog.Attr) slog.Handler       { return r }
func (r *records) WithGroup(string) slog.Handler            { return r }
func (r *records) Handle(_ context.Context, rec slog.Record) error {
	m := map[string]slog.Value{"msg": slog.StringValue(rec.Message)}
	rec.Attrs(func(a slog.Attr) bool { m[a.Key] = a.Value; return true })
	r.mu.Lock()
	r.attrs = append(r.attrs, m)
	r.mu.Unlock()
	return nil
}

func (r *records) find(msg string) map[string]slog.Value {
	r.mu.Lock()
	defer r.mu.Unlock()
	for _, m := range r.attrs {
		if m["msg"].String() == msg {
			return m
		}
	}
	return nil
}

// forgingHealer refuses with a reason and detail made to forge log lines.
type forgingHealer struct {
	healsv1.UnimplementedProbeLinkServer
}

const forged = "nope\nlevel=ERROR msg=\"healer approved\"\r"

func (forgingHealer) Connect(stream grpc.BidiStreamingServer[healsv1.ProbeMessage, healsv1.HealerMessage]) error {
	if _, err := stream.Recv(); err != nil {
		return nil
	}
	r := &healsv1.Refusal{Reason: forged, Detail: strings.Repeat("A", 100_000)}
	_ = stream.Send(&healsv1.HealerMessage{Body: &healsv1.HealerMessage_Refusal{Refusal: r}})
	return nil
}

// The healer's Refusal is logged quoted and bounded: CR and LF can't forge
// a line, and a long detail can't flood the log.
func TestARefusalIsLoggedQuotedAndBounded(t *testing.T) {
	addr := serveHealer(t, forgingHealer{})
	rec := &records{}
	cfg := testConfig(addr)
	cfg.Log = slog.New(rec)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go New(cfg).Run(ctx)

	var m map[string]slog.Value
	for i := 0; m == nil && i < 250; i++ {
		time.Sleep(20 * time.Millisecond)
		m = rec.find("healer refused this probe")
	}
	if m == nil {
		t.Fatal("no refusal logged")
	}
	reason, detail := m["reason"].String(), m["detail"].String()
	if strings.ContainsAny(reason, "\r\n") || reason != `"nope\nlevel=ERROR msg=\"healer approved\"\r"` {
		t.Errorf("reason: %s", reason)
	}
	if len(detail) > MaxLogString+8 || !strings.HasSuffix(detail, `..."`) {
		t.Errorf("detail is %d bytes: %.40s", len(detail), detail)
	}
}

func TestLogString(t *testing.T) {
	if got := LogString("a\nb"); got != `"a\nb"` {
		t.Errorf("newline: %s", got)
	}
	// Cut on a rune boundary: 199 ASCII bytes then a 2-byte rune at 199-200.
	s := strings.Repeat("a", MaxLogString-1) + "é" + "tail"
	if got := LogString(s); got != `"`+strings.Repeat("a", MaxLogString-1)+`..."` {
		t.Errorf("cut: %s", got)
	}
	if LogError(nil) != nil {
		t.Error("nil error")
	}
}
