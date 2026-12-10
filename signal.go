package heals

import (
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"time"

	"github.com/heals-dev/app/protocol/fingerprint"
	healsv1 "github.com/heals-dev/app/protocol/gen/go/heals/v1"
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
	Data     map[string]any // JSON-like; keep it small and free of secrets
	At       time.Time      // default now
}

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
		reason = err.Error()
		if len(reason) > 200 {
			reason = reason[:200]
		}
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
	data, err := structpb.NewStruct(s.Data)
	if err != nil {
		return nil, fmt.Errorf("heals: signal data: %w", err)
	}
	return &healsv1.Signal{
		Id: newID(), Source: s.Source, Type: "heals.signal." + s.Kind, Subject: s.Subject,
		Time: timestamppb.New(s.At), Data: data, Patient: p.cfg.Patient, Severity: sev,
		Fingerprint: fingerprint.Of(p.cfg.Patient, s.Kind, s.Source, s.Subject),
	}, nil
}

func newID() string {
	b := make([]byte, 16)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}
