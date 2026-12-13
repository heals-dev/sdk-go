package heals

import (
	"context"
	"errors"
)

// SmokeNoop is the remedy that does nothing, for `heals doctor --smoke`: a
// real heal, end to end (signal, incident, a signed step applied here,
// verified, kept), that changes nothing in the service. Opt-in: register it
// to offer it,
//
//	probe.Remedy(heals.SmokeNoop())
//
// It has the descriptor every heals probe gives it: smoke_noop, level 0,
// reversible, domain Ops, blast radius Process. It takes no params, and its
// undo does nothing either. The healer proposes it only through its
// built-in heals/smoke runbook, which only its own smoke signal triggers.
func SmokeNoop() Remedy {
	return Remedy{
		Name:          "smoke_noop",
		Level:         0,
		Reversibility: Reversible,
		BlastRadius:   Process,
		Domain:        Ops,
		Description:   "Do nothing: the heals doctor --smoke heal. Changes nothing.",
		Validate: func(params map[string]any) error {
			if len(params) != 0 {
				return errors.New("smoke_noop takes no params")
			}
			return nil
		},
		Apply:    func(context.Context, map[string]any) (any, error) { return smokeUndo{}, nil },
		Rollback: func(context.Context, any) error { return nil },
	}
}

// smokeUndo is what SmokeNoop's Apply returns: nothing to undo.
type smokeUndo struct{}
