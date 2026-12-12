package heals

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"math"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/heals-dev/sdk-go/internal/fingerprint"
	healsv1 "github.com/heals-dev/sdk-go/internal/healsv1"
	"google.golang.org/protobuf/types/known/structpb"
	"google.golang.org/protobuf/types/known/timestamppb"
)

// Signal is something that went wrong, or a vital sign. The same kind,
// source and subject make the same fingerprint, so repeats become one
// incident.
type Signal struct {
	Kind     string         // crash, vital, telemetry, log, ...
	Source   string         // what reports it, e.g. "worker"
	Subject  string         // what it is about, e.g. "orders"
	Severity string         // debug, info, warning, error, critical; default error
	Data     map[string]any // JSON-like, nested at most MaxDataDepth; NaN and ±Inf go as strings; keep it small and free of secrets
	At       time.Time      // default now; a time outside years 1 to 9999 (what a protobuf Timestamp holds) goes as now
}

// MaxDataDepth is how deeply Signal.Data may nest: the object itself is
// level 1, and each object or list in it one more. Deeper data is an error.
const MaxDataDepth = 16

var severities = map[string]healsv1.Severity{
	"debug": healsv1.Severity_SEVERITY_DEBUG, "info": healsv1.Severity_SEVERITY_INFO,
	"warning": healsv1.Severity_SEVERITY_WARNING, "error": healsv1.Severity_SEVERITY_ERROR,
	"critical": healsv1.Severity_SEVERITY_CRITICAL,
}

// Signal reports a signal. It is buffered and sent in the next batch.
func (p *Probe) Signal(s Signal) error {
	w, err := p.wire(s)
	if err != nil {
		return err
	}
	p.mu.Lock()
	l := p.link
	if l == nil {
		p.mu.Unlock()
		return fmt.Errorf("heals: Start the probe before reporting signals")
	}
	p.mu.Unlock()
	l.Enqueue(w)
	return nil
}

// Crash reports a crash of source (e.g. a worker) about subject, with the
// error's text as the reason (cut to 200 characters).
func (p *Probe) Crash(source, subject string, err error) error {
	reason := ""
	if err != nil {
		reason = cut(fmt.Sprint(err), 200) // fmt survives an Error method that panics
	}
	return p.Signal(Signal{Kind: "crash", Source: source, Subject: subject, Severity: "error", Data: map[string]any{"reason": reason}})
}

func (p *Probe) wire(s Signal) (*healsv1.Signal, error) {
	if s.Kind == "" || s.Source == "" {
		return nil, fmt.Errorf("heals: a signal needs a kind and a source")
	}
	if s.Severity == "" {
		s.Severity = "error"
	}
	sev, ok := severities[s.Severity]
	if !ok {
		return nil, fmt.Errorf("heals: unknown severity %q", s.Severity)
	}
	// An unset time, or one a Timestamp can't hold (an event's epoch value
	// gone wrong, say), goes as now: the healer can't use the signal, or the
	// batch that carries it, otherwise.
	at := timestamppb.New(s.At)
	if s.At.IsZero() || at.CheckValid() != nil {
		at = timestamppb.Now()
	}
	// Protobuf strings must be valid UTF-8: one bad string would make every
	// batch that holds it fail to send. NUL goes too: a store may refuse it.
	s.Kind, s.Source, s.Subject = valid(s.Kind), valid(s.Source), valid(s.Subject)
	// Cleaned before it is converted: structpb refuses a key or string that
	// is not UTF-8, and the signal would be lost instead of cleaned.
	clean, ok := cleanMap(s.Data, 1)
	if !ok {
		return nil, fmt.Errorf("heals: signal data nested deeper than %d levels", MaxDataDepth)
	}
	data, err := structpb.NewStruct(clean)
	if err != nil {
		return nil, fmt.Errorf("heals: signal data: %w", err)
	}
	return &healsv1.Signal{
		Id: newID(), Source: s.Source, Type: "heals.signal." + s.Kind, Subject: s.Subject,
		Time: at, Data: data, Patient: p.cfg.Patient, Severity: sev,
		Fingerprint: fingerprint.Of(p.cfg.Patient, s.Kind, s.Source, s.Subject),
	}, nil
}

// valid replaces bytes that are not UTF-8, and NUL, with U+FFFD.
func valid(s string) string {
	return strings.ReplaceAll(strings.ToValidUTF8(s, "\uFFFD"), "\x00", "\uFFFD")
}

// cleanMap copies m, at depth level, with every key and string made valid
// (see valid) and every number that is not finite (NaN, ±Inf: not JSON, and
// a store may refuse them) made the string protobuf's JSON gives it ("NaN",
// "Infinity", "-Infinity"); false when m nests deeper than MaxDataDepth.
// Values of other types are left as they are, for structpb to take or refuse.
func cleanMap(m map[string]any, level int) (map[string]any, bool) {
	if level > MaxDataDepth {
		return nil, false
	}
	out := make(map[string]any, len(m))
	for k, v := range m {
		c, ok := cleanAny(v, level)
		if !ok {
			return nil, false
		}
		out[valid(k)] = c
	}
	return out, true
}

func cleanAny(v any, level int) (any, bool) {
	switch v := v.(type) {
	case string:
		return valid(v), true
	case float64:
		return finite(v), true
	case float32:
		return finite(float64(v)), true
	case json.Number:
		// Out of a double's range parses as ±Inf (with an error).
		if f, err := v.Float64(); err == nil || math.IsInf(f, 0) {
			return finite(f), true
		}
		return v, true
	case map[string]any:
		return cleanMap(v, level+1)
	case []any:
		if level+1 > MaxDataDepth {
			return nil, false
		}
		out := make([]any, len(v))
		for i, e := range v {
			c, ok := cleanAny(e, level+1)
			if !ok {
				return nil, false
			}
			out[i] = c
		}
		return out, true
	}
	return v, true
}

// finite is f, or for NaN and ±Inf the string protobuf's JSON mapping uses.
func finite(f float64) any {
	switch {
	case math.IsNaN(f):
		return "NaN"
	case math.IsInf(f, 1):
		return "Infinity"
	case math.IsInf(f, -1):
		return "-Infinity"
	}
	return f
}

// cut makes s valid UTF-8 and at most n bytes, cutting on a rune boundary.
func cut(s string, n int) string {
	s = valid(s)
	if len(s) <= n {
		return s
	}
	for n > 0 && !utf8.RuneStart(s[n]) {
		n--
	}
	return s[:n]
}

func newID() string {
	b := make([]byte, 16)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}
