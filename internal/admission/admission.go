// Package admission is the probe side of the heals treatment protocol in Go:
// the checks a probe runs on a signed treatment step before running anything,
// in the order docs/14-protocol.md fixes. The first failure wins and nothing
// runs. It mirrors HealProtocol.Admission in Elixir; both pass the shared
// vectors in protocol/conformance.
//
//	bad_signature → patient_mismatch → expired → replay → unknown_remedy →
//	kill_switch → rate_limited → invalid_params
package admission

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/sha512"
	"slices"
	"time"

	healsv1 "github.com/heals-dev/sdk-go/internal/healsv1"
	"google.golang.org/protobuf/proto"
)

// Reason says why a step was refused; empty means admitted.
type Reason string

// The rejection reasons, in the order they are checked.
const (
	BadSignature    Reason = "bad_signature"
	PatientMismatch Reason = "patient_mismatch"
	Expired         Reason = "expired"
	Replay          Reason = "replay"
	UnknownRemedy   Reason = "unknown_remedy"
	KillSwitch      Reason = "kill_switch"
	RateLimited     Reason = "rate_limited"
	InvalidParams   Reason = "invalid_params"
)

// SpendsNonce says whether a step that ends with reason r uses up its nonce,
// so the same envelope is a replay from then on: an admitted step (empty
// reason) and every refusal past the signature, patient, expiry and session
// checks. A step refused for a passing reason (the kill switch, a rate limit,
// its params) can't be sent again and run later in the session.
func SpendsNonce(r Reason) bool {
	switch r {
	case "", UnknownRemedy, KillSwitch, RateLimited, InvalidParams:
		return true
	}
	return false
}

// Algorithm names on the wire.
const (
	MLDSA87   = "ml-dsa-87"
	ECDSAP384 = "ecdsa-p384-sha384"
	Ed25519   = "ed25519"
)

// DefaultAllowed is CNSA-approved only: Ed25519 must be allowed explicitly.
var DefaultAllowed = []string{MLDSA87, ECDSAP384}

// Skew is how far clocks may disagree: a step is still accepted this long
// after expires_at, and may be issued this far in the future.
const Skew = 30 * time.Second

// MaxLifetime is the longest a step may be valid, from issued_at to
// expires_at. With StoreStartedAt it keeps every admissible step inside the
// life of the probe's in-memory nonce store, so a restart can't readmit a
// step that already ran.
const MaxLifetime = 300 * time.Second

// Key is a pinned healer key: its algorithm and raw public key.
type Key struct {
	Algorithm string
	Public    []byte
}

// Context is the probe's own state, passed in so the checks stay pure.
type Context struct {
	Keys              map[string]Key
	AllowedAlgorithms []string // nil means DefaultAllowed
	Patient           string
	Now               time.Time
	// StoreStartedAt is when the probe's nonce store was created. A step
	// issued before it is expired: the store can't know whether it already
	// ran. No skew applies, so a restart soon after a step was issued can't
	// readmit it. Every probe sets it; the zero time sets no bound.
	StoreStartedAt time.Time
	// SessionID is the probe's current session (Welcome.session_id). A step
	// issued for another session, or for none, is a replay: a restart or a
	// reconnect starts a new session, so a captured step can't run again,
	// whatever its times say (protocol 1.3). Empty admits nothing.
	SessionID string
	// ForgottenUntil is the latest expires_at of a step whose nonce the
	// store has forgotten. A step that expires at or before it is a replay:
	// its nonce may have been forgotten, whatever the clock says now. It is
	// a time the healer signed, so a wrong local clock can't move it. The
	// zero time sets no bound.
	ForgottenUntil time.Time
	SeenNonce      func(nonce []byte) bool
	Registered     func(remedy string) bool
	KillSwitch     bool
	WithinLimits   func(step *healsv1.TreatmentStep) bool
	Validate       func(step *healsv1.TreatmentStep) error
}

// Admit runs every check in order. It returns the decoded step and an empty
// reason when the step may run.
func Admit(env *healsv1.SignedEnvelope, ctx Context) (*healsv1.TreatmentStep, Reason) {
	step, ok := Verify(env, ctx.Keys, ctx.AllowedAlgorithms)
	switch {
	case !ok:
		return nil, BadSignature
	case step.GetPatient() != ctx.Patient:
		return step, PatientMismatch
	case !fresh(step, ctx.Now, ctx.StoreStartedAt):
		return step, Expired
	case ctx.SessionID == "" || step.GetSessionId() != ctx.SessionID:
		return step, Replay
	case ctx.SeenNonce(step.GetNonce()) || !step.GetExpiresAt().AsTime().After(ctx.ForgottenUntil):
		return step, Replay
	case !ctx.Registered(step.GetRemedy()):
		return step, UnknownRemedy
	case ctx.KillSwitch:
		return step, KillSwitch
	case !ctx.WithinLimits(step):
		return step, RateLimited
	case ctx.Validate(step) != nil:
		return step, InvalidParams
	}
	return step, ""
}

// Verify checks the envelope against the pinned keys: the envelope must name
// the same algorithm as the key it claims, that algorithm must be allowed,
// and the signature must verify over the payload.
func Verify(env *healsv1.SignedEnvelope, keys map[string]Key, allowed []string) (*healsv1.TreatmentStep, bool) {
	if allowed == nil {
		allowed = DefaultAllowed
	}
	key, known := keys[env.GetKeyId()]
	if !known || env.GetAlgorithm() != key.Algorithm || !slices.Contains(allowed, key.Algorithm) {
		return nil, false
	}
	if !signatureValid(key, env.GetPayload(), env.GetSignature()) {
		return nil, false
	}
	var step healsv1.TreatmentStep
	if err := proto.Unmarshal(env.GetPayload(), &step); err != nil {
		return nil, false
	}
	return &step, true
}

func signatureValid(key Key, payload, sig []byte) bool {
	switch key.Algorithm {
	case MLDSA87:
		pk, err := mldsa.NewPublicKey(mldsa.MLDSA87(), key.Public)
		return err == nil && mldsa.Verify(pk, payload, sig, nil) == nil
	case ECDSAP384:
		pk, err := ecdsa.ParseUncompressedPublicKey(elliptic.P384(), key.Public)
		digest := sha512.Sum384(payload)
		return err == nil && ecdsa.VerifyASN1(pk, digest[:], sig)
	case Ed25519:
		return len(key.Public) == ed25519.PublicKeySize && ed25519.Verify(ed25519.PublicKey(key.Public), payload, sig)
	}
	return false
}

func fresh(step *healsv1.TreatmentStep, now, storeStarted time.Time) bool {
	if step.GetExpiresAt() == nil || step.GetIssuedAt() == nil {
		return false
	}
	issued, expires := step.GetIssuedAt().AsTime(), step.GetExpiresAt().AsTime()
	return !now.After(expires.Add(Skew)) &&
		!issued.After(now.Add(Skew)) &&
		expires.Sub(issued) <= MaxLifetime &&
		!issued.Before(storeStarted)
}

// Wire is the protocol enum for a reason.
func Wire(r Reason) healsv1.RejectReason {
	switch r {
	case BadSignature:
		return healsv1.RejectReason_REJECT_REASON_BAD_SIGNATURE
	case PatientMismatch:
		return healsv1.RejectReason_REJECT_REASON_PATIENT_MISMATCH
	case Expired:
		return healsv1.RejectReason_REJECT_REASON_EXPIRED
	case Replay:
		return healsv1.RejectReason_REJECT_REASON_REPLAY
	case UnknownRemedy:
		return healsv1.RejectReason_REJECT_REASON_UNKNOWN_REMEDY
	case KillSwitch:
		return healsv1.RejectReason_REJECT_REASON_KILL_SWITCH
	case RateLimited:
		return healsv1.RejectReason_REJECT_REASON_RATE_LIMITED
	case InvalidParams:
		return healsv1.RejectReason_REJECT_REASON_INVALID_PARAMS
	}
	return healsv1.RejectReason_REJECT_REASON_UNSPECIFIED
}
