// Package fingerprint computes heals signal fingerprints with the protocol's
// language-neutral rule (docs/14-protocol.md): the first 16 hex characters of
// SHA-256 over patient, kind, source and subject, joined by the unit
// separator 0x1F. An empty subject is "".
package fingerprint

import (
	"crypto/sha256"
	"encoding/hex"
	"strings"
)

// Of returns the fingerprint for one signal.
func Of(patient, kind, source, subject string) string {
	sum := sha256.Sum256([]byte(strings.Join([]string{patient, kind, source, subject}, "\x1f")))
	return hex.EncodeToString(sum[:])[:16]
}
