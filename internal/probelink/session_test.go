package probelink

import (
	"context"
	"encoding/hex"
	"net"
	"net/netip"
	"strings"
	"testing"
	"time"

	healsv1 "github.com/heals-dev/sdk-go/internal/healsv1"
	"google.golang.org/grpc"
	"google.golang.org/grpc/metadata"
	"google.golang.org/protobuf/proto"
)

// sessionFor is the session id a healer gives the connection whose Hello
// this is: the hex of its nonce, ".", a suffix.
func sessionFor(h *healsv1.Hello, suffix string) string {
	return hex.EncodeToString(h.GetProbeNonce()) + "." + suffix
}

func TestOwnSession(t *testing.T) {
	nonce := make([]byte, 16)
	nonce[15] = 7
	prefix := hex.EncodeToString(nonce)
	other := make([]byte, 16)
	cases := map[string]bool{
		prefix + ".abc":                  true,
		prefix + "abc":                   false,
		hex.EncodeToString(other) + ".x": false,
		"s-1":                            false,
		"":                               false,
	}
	for id, want := range cases {
		if OwnSession(id, nonce) != want {
			t.Errorf("OwnSession(%q) = %v", id, !want)
		}
	}
	if OwnSession(prefix+".abc", nonce[:8]) {
		t.Error("a short nonce owns nothing")
	}
}

// wrongSessionHealer answers every Hello with a session id for another
// connection, and counts the Hellos.
type wrongSessionHealer struct {
	healsv1.UnimplementedProbeLinkServer
	hellos chan *healsv1.Hello
	silent bool
}

func (h *wrongSessionHealer) Connect(stream grpc.BidiStreamingServer[healsv1.ProbeMessage, healsv1.HealerMessage]) error {
	msg, err := stream.Recv()
	if err != nil {
		return nil
	}
	h.hellos <- msg.GetHello()
	if h.silent {
		<-stream.Context().Done()
		return nil
	}
	w := &healsv1.Welcome{SessionId: strings.Repeat("0", 32) + ".stolen", MaxBatchSize: 10, HeartbeatSeconds: 60}
	_ = stream.Send(&healsv1.HealerMessage{Body: &healsv1.HealerMessage_Welcome{Welcome: w}})
	<-stream.Context().Done()
	return nil
}

func serveHealer(t *testing.T, srv healsv1.ProbeLinkServer) string {
	t.Helper()
	lis, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	s := grpc.NewServer(grpc.MaxSendMsgSize(16 << 20))
	healsv1.RegisterProbeLinkServer(s, srv)
	go func() { _ = s.Serve(lis) }()
	t.Cleanup(s.Stop)
	return lis.Addr().String()
}

func TestAWelcomeForAnotherConnectionIsDropped(t *testing.T) {
	h := &wrongSessionHealer{hellos: make(chan *healsv1.Hello, 8)}
	addr := serveHealer(t, h)
	cfg := testConfig(addr)
	cfg.MinBackoff = 20 * time.Millisecond
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	l := New(cfg)
	go l.Run(ctx)

	var nonces []string
	for len(nonces) < 2 {
		select {
		case hello := <-h.hellos:
			if len(hello.GetProbeNonce()) != 16 {
				t.Fatalf("nonce: %x", hello.GetProbeNonce())
			}
			nonces = append(nonces, hex.EncodeToString(hello.GetProbeNonce()))
		case <-time.After(5 * time.Second):
			t.Fatal("the link didn't reconnect after a foreign Welcome")
		}
	}
	if nonces[0] == nonces[1] {
		t.Error("each connection needs a fresh nonce")
	}
	if l.Stats().Status == "ready" {
		t.Error("ready on a session for another connection")
	}
}

func TestNoWelcomeInTimeReconnects(t *testing.T) {
	if testing.Short() {
		t.Skip("waits for the Welcome deadline")
	}
	h := &wrongSessionHealer{hellos: make(chan *healsv1.Hello, 8), silent: true}
	addr := serveHealer(t, h)
	cfg := testConfig(addr)
	cfg.MinBackoff = 20 * time.Millisecond
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go New(cfg).Run(ctx)

	<-h.hellos
	select {
	case <-h.hellos:
	case <-time.After(WelcomeTimeout + 5*time.Second):
		t.Fatal("a silent healer held the link past the Welcome deadline")
	}
}

func TestPlaintextOnlyToLoopbackAfterResolving(t *testing.T) {
	ctx := context.Background()
	to := func(ips ...string) func(context.Context, string) ([]netip.Addr, error) {
		return func(context.Context, string) ([]netip.Addr, error) {
			var out []netip.Addr
			for _, ip := range ips {
				out = append(out, netip.MustParseAddr(ip))
			}
			return out, nil
		}
	}
	ok := map[string]struct {
		addr   string
		lookup func(context.Context, string) ([]netip.Addr, error)
		want   string
	}{
		"literal v4": {"127.0.0.2:1", to("10.0.0.1"), "127.0.0.2:1"},
		"literal v6": {"[::1]:1", nil, "[::1]:1"},
		"name v4":    {"healer.test:7443", to("127.0.0.1"), "127.0.0.1:7443"},
		"name v6":    {"healer.test:7443", to("::1"), "[::1]:7443"},
	}
	for name, c := range ok {
		got, err := PlaintextTarget(ctx, c.addr, c.lookup)
		if err != nil || got != c.want {
			t.Errorf("%s: %q, %v", name, got, err)
		}
	}
	bad := map[string]struct {
		addr   string
		lookup func(context.Context, string) ([]netip.Addr, error)
	}{
		"literal":    {"10.0.0.1:1", nil},
		"name":       {"localhost:7443", to("10.0.0.1")},
		"mixed":      {"healer.test:1", to("127.0.0.1", "10.0.0.1")},
		"nothing":    {"healer.test:1", to()},
		"no port":    {"127.0.0.1", nil},
		"unresolved": {"healer.test:1", func(context.Context, string) ([]netip.Addr, error) { return nil, net.UnknownNetworkError("x") }},
	}
	for name, c := range bad {
		if got, err := PlaintextTarget(ctx, c.addr, c.lookup); err == nil {
			t.Errorf("%s: got %q, want an error", name, got)
		}
	}
}

func TestBatchesAreBoundedInBytes(t *testing.T) {
	l := New(Config{Patient: "p", MaxBuffer: 100})
	big := func(n int) *healsv1.Signal {
		return &healsv1.Signal{Id: "x", Source: strings.Repeat("a", n)}
	}
	l.Enqueue(big(MaxSignalBytes + 1)) // too large: dropped
	for i := 0; i < 20; i++ {
		l.Enqueue(big(60 << 10))
	}
	batch, dropped := l.take(500)
	if dropped != 1 {
		t.Errorf("dropped: %d", dropped)
	}
	size := 0
	for _, s := range batch {
		size += proto.Size(s)
	}
	if size > MaxBatchBytes || len(batch) == 0 || len(batch) == 20 {
		t.Errorf("batch: %d signals, %d bytes", len(batch), size)
	}
	rest, _ := l.take(500)
	if len(batch)+len(rest) != 20 {
		t.Errorf("signals lost: %d + %d", len(batch), len(rest))
	}
}

// A full batch stays within MaxBatchBytes as sent: each signal's tag and
// length, the batch's own fields and the ProbeMessage around it count too.
func TestAFullBatchIsAtMostMaxBatchBytesAsSent(t *testing.T) {
	l := New(Config{Patient: "p", MaxBuffer: 1000})
	s := &healsv1.Signal{Id: "x"}
	s.Subject = strings.Repeat("a", 2100-proto.Size(s)-3)
	if proto.Size(s) != 2100 {
		t.Fatalf("signal of %d bytes", proto.Size(s))
	}
	for range 600 {
		l.Enqueue(s)
	}
	batch, _ := l.take(1000)
	if len(batch) < 400 {
		t.Fatalf("batch of %d", len(batch))
	}
	m := &healsv1.ProbeMessage{Body: &healsv1.ProbeMessage_Signals{Signals: &healsv1.SignalBatch{Signals: batch, Dropped: ^uint64(0), BatchId: ^uint64(0)}}}
	if n := proto.Size(m); n > MaxBatchBytes {
		t.Fatalf("a batch of %d bytes, over %d", n, MaxBatchBytes)
	}
}

// hugeHealer welcomes the probe properly, then sends one message over the
// receive limit.
type hugeHealer struct {
	healsv1.UnimplementedProbeLinkServer
	hellos chan *healsv1.Hello
	size   int // of the query name; default MaxRecvBytes+1
}

func (h *hugeHealer) Connect(stream grpc.BidiStreamingServer[healsv1.ProbeMessage, healsv1.HealerMessage]) error {
	msg, err := stream.Recv()
	if err != nil {
		return nil
	}
	h.hellos <- msg.GetHello()
	w := &healsv1.Welcome{SessionId: sessionFor(msg.GetHello(), "big"), MaxBatchSize: 10, HeartbeatSeconds: 60}
	_ = stream.Send(&healsv1.HealerMessage{Body: &healsv1.HealerMessage_Welcome{Welcome: w}})
	size := h.size
	if size == 0 {
		size = MaxRecvBytes + 1
	}
	q := &healsv1.Query{QueryId: "q", Name: strings.Repeat("x", size)}
	_ = stream.Send(&healsv1.HealerMessage{Body: &healsv1.HealerMessage_Query{Query: q}})
	<-stream.Context().Done()
	return nil
}

func TestAMessageOverTheReceiveLimitEndsTheSession(t *testing.T) {
	h := &hugeHealer{hellos: make(chan *healsv1.Hello, 8)}
	addr := serveHealer(t, h)
	cfg := testConfig(addr)
	cfg.MinBackoff = 20 * time.Millisecond
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go New(cfg).Run(ctx)

	<-h.hellos
	select {
	case <-h.hellos:
	case <-time.After(10 * time.Second):
		t.Fatal("an oversized message didn't end the session")
	}
}

// headerHealer answers Hello with headers over MaxHeaderListBytes, then a
// proper Welcome.
type headerHealer struct {
	healsv1.UnimplementedProbeLinkServer
	hellos chan *healsv1.Hello
}

func (h *headerHealer) Connect(stream grpc.BidiStreamingServer[healsv1.ProbeMessage, healsv1.HealerMessage]) error {
	msg, err := stream.Recv()
	if err != nil {
		return nil
	}
	h.hellos <- msg.GetHello()
	if err := stream.SendHeader(metadata.Pairs("x-pad", strings.Repeat("x", 4*MaxHeaderListBytes))); err != nil {
		return err
	}
	w := &healsv1.Welcome{SessionId: sessionFor(msg.GetHello(), "pad"), MaxBatchSize: 10, HeartbeatSeconds: 60}
	_ = stream.Send(&healsv1.HealerMessage{Body: &healsv1.HealerMessage_Welcome{Welcome: w}})
	<-stream.Context().Done()
	return nil
}

// Headers from the healer over MaxHeaderListBytes end the session, as a
// message over MaxRecvBytes does: gRPC's own default would take 16 MiB.
func TestHeadersOverTheLimitEndTheSession(t *testing.T) {
	h := &headerHealer{hellos: make(chan *healsv1.Hello, 8)}
	addr := serveHealer(t, h)
	cfg := testConfig(addr)
	cfg.MinBackoff = 20 * time.Millisecond
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go New(cfg).Run(ctx)

	<-h.hellos
	select {
	case <-h.hellos:
	case <-time.After(15 * time.Second):
		t.Fatal("oversized headers didn't end the session")
	}
}
