// Cross-language check of the shared vectors: Go must compute the same
// fingerprints, accept exactly the signatures that Elixir produced, and reach
// the same admission decision as HealProtocol.Admission for every case
// (protocol/admission).
package admission_test

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/sha512"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"slices"
	"testing"
	"time"

	"github.com/heals-dev/sdk-go/internal/admission"

	"github.com/heals-dev/sdk-go/internal/fingerprint"
	healsv1 "github.com/heals-dev/sdk-go/internal/healsv1"
	"google.golang.org/protobuf/proto"
)

type vectors struct {
	Keys []struct {
		KeyID        string `json:"key_id"`
		Algorithm    string `json:"algorithm"`
		PublicKeyHex string `json:"public_key_hex"`
	} `json:"keys"`
	Fingerprints []struct {
		Patient, Kind, Source, Subject, Fingerprint string
	} `json:"fingerprints"`
	Admission []struct {
		Name           string `json:"name"`
		EnvelopeB64    string `json:"envelope_b64"`
		Expect         string `json:"expect"`
		SignatureValid bool   `json:"signature_valid"`
		SpendsNonce    bool   `json:"spends_nonce"`
		Context        struct {
			AllowedAlgorithms []string `json:"allowed_algorithms"`
			KillSwitch        bool     `json:"kill_switch"`
			Now               string   `json:"now"`
			Patient           string   `json:"patient"`
			Registered        []string `json:"registered"`
			SeenNoncesHex     []string `json:"seen_nonces_hex"`
			StoreStartedAt    string   `json:"store_started_at"`
			SessionID         string   `json:"session_id"`
			ValidParams       bool     `json:"valid_params"`
			WithinLimits      bool     `json:"within_limits"`
		} `json:"context"`
	} `json:"admission"`
}

func load(t *testing.T) vectors {
	t.Helper()
	raw, err := os.ReadFile("testdata/vectors.json")
	if err != nil {
		t.Fatal(err)
	}
	var v vectors
	if err := json.Unmarshal(raw, &v); err != nil {
		t.Fatal(err)
	}
	return v
}

func TestFingerprints(t *testing.T) {
	for _, f := range load(t).Fingerprints {
		if got := fingerprint.Of(f.Patient, f.Kind, f.Source, f.Subject); got != f.Fingerprint {
			t.Errorf("%s/%s: got %s, want %s", f.Patient, f.Source, got, f.Fingerprint)
		}
	}
}

// verify checks a signature the way every SDK must: the envelope's algorithm
// must equal the pinned key's algorithm, then the signature must verify.
func verify(alg string, pub []byte, env *healsv1.SignedEnvelope) bool {
	if env.GetAlgorithm() != alg {
		return false
	}
	payload, sig := env.GetPayload(), env.GetSignature()
	switch alg {
	case "ml-dsa-87":
		pk, err := mldsa.NewPublicKey(mldsa.MLDSA87(), pub)
		return err == nil && mldsa.Verify(pk, payload, sig, nil) == nil
	case "ecdsa-p384-sha384":
		pk, err := ecdsa.ParseUncompressedPublicKey(elliptic.P384(), pub)
		digest := sha512.Sum384(payload)
		return err == nil && ecdsa.VerifyASN1(pk, digest[:], sig)
	case "ed25519":
		return len(pub) == ed25519.PublicKeySize && ed25519.Verify(ed25519.PublicKey(pub), payload, sig)
	}
	return false
}

func TestSignatures(t *testing.T) {
	v := load(t)
	type key struct {
		alg string
		pub []byte
	}
	keys := map[string]key{}
	for _, k := range v.Keys {
		pub, err := hex.DecodeString(k.PublicKeyHex)
		if err != nil {
			t.Fatal(err)
		}
		keys[k.KeyID] = key{k.Algorithm, pub}
	}
	seen := map[string]bool{}

	for _, c := range v.Admission {
		raw, err := base64.StdEncoding.DecodeString(c.EnvelopeB64)
		if err != nil {
			t.Fatalf("%s: %v", c.Name, err)
		}
		var env healsv1.SignedEnvelope
		if err := proto.Unmarshal(raw, &env); err != nil {
			t.Fatalf("%s: %v", c.Name, err)
		}
		k, known := keys[env.GetKeyId()]
		valid := known && verify(k.alg, k.pub, &env)
		if valid {
			var step healsv1.TreatmentStep
			if err := proto.Unmarshal(env.GetPayload(), &step); err != nil {
				valid = false
			}
			seen[env.GetAlgorithm()] = true
		}
		if valid != c.SignatureValid {
			t.Errorf("%s: signature valid=%v, vector says %v", c.Name, valid, c.SignatureValid)
		}
	}
	for _, alg := range []string{"ml-dsa-87", "ecdsa-p384-sha384", "ed25519"} {
		if !seen[alg] {
			t.Errorf("no valid %s signature was verified", alg)
		}
	}
}

func TestAdmissionOrder(t *testing.T) {
	v := load(t)
	keys := map[string]admission.Key{}
	for _, k := range v.Keys {
		pub, _ := hex.DecodeString(k.PublicKeyHex)
		keys[k.KeyID] = admission.Key{Algorithm: k.Algorithm, Public: pub}
	}
	for _, c := range v.Admission {
		raw, _ := base64.StdEncoding.DecodeString(c.EnvelopeB64)
		var env healsv1.SignedEnvelope
		if err := proto.Unmarshal(raw, &env); err != nil {
			t.Fatalf("%s: %v", c.Name, err)
		}
		now, err := time.Parse(time.RFC3339, c.Context.Now)
		if err != nil {
			t.Fatalf("%s: %v", c.Name, err)
		}
		started, err := time.Parse(time.RFC3339, c.Context.StoreStartedAt)
		if err != nil {
			t.Fatalf("%s: %v", c.Name, err)
		}
		cx := c.Context
		ctx := admission.Context{
			Keys:              keys,
			AllowedAlgorithms: cx.AllowedAlgorithms,
			Patient:           cx.Patient,
			Now:               now,
			StoreStartedAt:    started,
			SessionID:         cx.SessionID,
			SeenNonce:         func(n []byte) bool { return slices.Contains(cx.SeenNoncesHex, hex.EncodeToString(n)) },
			Registered:        func(r string) bool { return slices.Contains(cx.Registered, r) },
			KillSwitch:        cx.KillSwitch,
			WithinLimits:      func(*healsv1.TreatmentStep) bool { return cx.WithinLimits },
			Validate: func(*healsv1.TreatmentStep) error {
				if cx.ValidParams {
					return nil
				}
				return errors.New("invalid")
			},
		}
		step, reason := admission.Admit(&env, ctx)
		got := string(reason)
		if got == "" {
			got = "ok"
		}
		if got != c.Expect {
			t.Errorf("%s: got %s, want %s", c.Name, got, c.Expect)
		}
		if spends := step != nil && admission.SpendsNonce(reason); spends != c.SpendsNonce {
			t.Errorf("%s: spends nonce %v, want %v", c.Name, spends, c.SpendsNonce)
		}
	}
}
