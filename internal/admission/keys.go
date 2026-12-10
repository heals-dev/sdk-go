package admission

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"os"
)

// ReadPinned reads the healer's public key files (the format of
// HealProtocol.Keys: {"key_id", "algorithm", "public"} with base64 keys).
func ReadPinned(paths ...string) (map[string]Key, error) {
	keys := map[string]Key{}
	for _, path := range paths {
		raw, err := os.ReadFile(path)
		if err != nil {
			return nil, err
		}
		var f struct {
			KeyID     string `json:"key_id"`
			Algorithm string `json:"algorithm"`
			Public    string `json:"public"`
		}
		if err := json.Unmarshal(raw, &f); err != nil {
			return nil, fmt.Errorf("%s: %w", path, err)
		}
		switch f.Algorithm {
		case MLDSA87, ECDSAP384, Ed25519:
		default:
			return nil, fmt.Errorf("%s: unknown algorithm %q", path, f.Algorithm)
		}
		pub, err := base64.StdEncoding.DecodeString(f.Public)
		if err != nil || f.KeyID == "" {
			return nil, fmt.Errorf("%s: missing key id or bad public key", path)
		}
		keys[f.KeyID] = Key{Algorithm: f.Algorithm, Public: pub}
	}
	return keys, nil
}
