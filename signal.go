package heals

import (
	"crypto/rand"
	"encoding/hex"
	"fmt"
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
	Data     map[string]any // JSON-like, nested at most MaxDataDepth; keep it small and free of secrets
	At       time.Time      // default now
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
	if s.At.IsZero() {
		s.At = time.Now()
	}
	// Protobuf strings must be valid UTF-8: one bad string would make every
	// batch that holds it fail to send. NUL goes too: a store may refuse it.
	s.Kind, s.Source, s.Subject = valid(s.Kind), valid(s.Source), valid(s.Subject)
	data, err := structpb.NewStruct(s.Data)
	if err != nil {
		return nil, fmt.Errorf("heals: signal data: %w", err)
	}
	if !cleanStruct(data, 1) {
		return nil, fmt.Errorf("heals: signal data nested deeper than %d levels", MaxDataDepth)
	}
	return &healsv1.Signal{
		Id: newID(), Source: s.Source, Type: "heals.signal." + s.Kind, Subject: s.Subject,
		Time: timestamppb.New(s.At), Data: data, Patient: p.cfg.Patient, Severity: sev,
		Fingerprint: fingerprint.Of(p.cfg.Patient, s.Kind, s.Source, s.Subject),
	}, nil
}

// valid replaces bytes that are not UTF-8, and NUL, with U+FFFD.
func valid(s string) string {
	return strings.ReplaceAll(strings.ToValidUTF8(s, "\uFFFD"), "\x00", "\uFFFD")
}

// cleanStruct makes every key and string in s, at depth level, valid (see
// valid); false when s nests deeper than MaxDataDepth.
func cleanStruct(s *structpb.Struct, level int) bool {
	if level > MaxDataDepth {
		return false
	}
	for k, v := range s.GetFields() {
		if c := valid(k); c != k {
			delete(s.Fields, k)
			s.Fields[c] = v
		}
		if !cleanValue(v, level) {
			return false
		}
	}
	return true
}

func cleanValue(v *structpb.Value, level int) bool {
	switch k := v.GetKind().(type) {
	case *structpb.Value_StringValue:
		k.StringValue = valid(k.StringValue)
	case *structpb.Value_StructValue:
		return cleanStruct(k.StructValue, level+1)
	case *structpb.Value_ListValue:
		if level+1 > MaxDataDepth {
			return false
		}
		for _, e := range k.ListValue.GetValues() {
			if !cleanValue(e, level+1) {
				return false
			}
		}
	}
	return true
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
