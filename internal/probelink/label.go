package probelink

import "google.golang.org/protobuf/encoding/protowire"

// MaxLabelFields is how many fields of an unverified payload Label reads.
const MaxLabelFields = 32

// Label reads only the treatment_id (field 1) and step_index (field 2) of a
// serialized TreatmentStep, skipping every other field without decoding it.
// A refusal of a step that wasn't verified labels its answer with them: the
// payload is the peer's, so it is never decoded in full (its params can be
// a deep Struct) for a step that will not run. A payload that can't be read
// gives what was read before the fault, or an empty label. It reads at most
// MaxLabelFields fields: a step is encoded in field order, so its id and
// index come first, and a payload of many small fields from a peer without
// the signing key costs no more than that to refuse.
func Label(payload []byte) (treatmentID string, stepIndex uint32) {
	b := payload
	for fields := 0; len(b) > 0 && fields < MaxLabelFields; fields++ {
		num, typ, n := protowire.ConsumeTag(b)
		if n < 0 {
			return treatmentID, stepIndex
		}
		b = b[n:]
		switch {
		case num == 1 && typ == protowire.BytesType:
			v, n := protowire.ConsumeBytes(b)
			if n < 0 {
				return treatmentID, stepIndex
			}
			treatmentID, b = string(v), b[n:]
			continue
		case num == 2 && typ == protowire.VarintType:
			v, n := protowire.ConsumeVarint(b)
			if n < 0 {
				return treatmentID, stepIndex
			}
			stepIndex, b = uint32(v), b[n:]
			continue
		}
		n = protowire.ConsumeFieldValue(num, typ, b)
		if n < 0 {
			return treatmentID, stepIndex
		}
		b = b[n:]
	}
	return treatmentID, stepIndex
}
