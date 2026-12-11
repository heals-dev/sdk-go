package heals

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"slices"
	"unicode/utf8"

	healsv1 "github.com/heals-dev/sdk-go/internal/healsv1"
)

// Reversibility says whether a remedy can be undone.
type Reversibility int

// Reversibility values.
const (
	Reversible    Reversibility = iota + 1 // Rollback restores the previous state
	Compensatable                          // a different action restores the effect
	ForwardOnly                            // can't be undone
)

// BlastRadius is how much a remedy can affect.
type BlastRadius int

// BlastRadius values.
const (
	Process BlastRadius = iota + 1
	Subtree
	Application
	Node
	External
)

// Domain is which part of the estate a remedy acts on.
type Domain int

// Domain values.
const (
	App Domain = iota + 1
	Infra
	Ops
)

// Remedy is one typed, validated action the healer may ask this service to
// run. Params arrive as JSON: string keys, strings, booleans, and numbers as
// float64.
type Remedy struct {
	Name          string
	Level         uint32        // 0 to 4; the policy gate uses it, with Reversibility
	Reversibility Reversibility // default Reversible
	BlastRadius   BlastRadius   // default Process
	Domain        Domain        // default App
	Description   string

	// Validate checks params and changes nothing. Optional.
	Validate func(params map[string]any) error
	// Apply acts and returns what Rollback needs to undo it.
	Apply func(ctx context.Context, params map[string]any) (undo any, err error)
	// Rollback undoes an Apply. Not needed for ForwardOnly remedies.
	Rollback func(ctx context.Context, undo any) error
}

func (r *Remedy) check() error {
	switch {
	case r.Name == "":
		return errors.New("heals: a remedy needs a name")
	case !utf8.ValidString(r.Name) || !utf8.ValidString(r.Description):
		return errors.New("heals: a remedy's name and description must be valid UTF-8")
	case r.Level > 4:
		return fmt.Errorf("heals: remedy %q: level must be 0 to 4", r.Name)
	case r.Description == "":
		return fmt.Errorf("heals: remedy %q needs a description", r.Name)
	case r.Apply == nil:
		return fmt.Errorf("heals: remedy %q needs Apply", r.Name)
	}
	if r.Reversibility == 0 {
		r.Reversibility = Reversible
	}
	if r.BlastRadius == 0 {
		r.BlastRadius = Process
	}
	if r.Domain == 0 {
		r.Domain = App
	}
	if r.Reversibility != ForwardOnly && r.Rollback == nil {
		return fmt.Errorf("heals: remedy %q can be undone, so it needs Rollback", r.Name)
	}
	return nil
}

func (r Remedy) descriptor() *healsv1.RemedyDescriptor {
	return &healsv1.RemedyDescriptor{
		Name:          r.Name,
		Domain:        healsv1.Domain(r.Domain),
		Level:         r.Level,
		Reversibility: healsv1.Reversibility(r.Reversibility),
		BlastRadius:   healsv1.BlastRadius(r.BlastRadius),
		Description:   r.Description,
	}
}

func sortedNames(m map[string]Remedy) []string { return slices.Sorted(maps.Keys(m)) }
