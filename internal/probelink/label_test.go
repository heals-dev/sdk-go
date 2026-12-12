package probelink

import (
	"testing"

	healsv1 "github.com/heals-dev/sdk-go/internal/healsv1"
	"google.golang.org/protobuf/encoding/protowire"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/structpb"
)

// Label reads the treatment id and step index of a step it never decodes
// in full: params that are not even valid protobuf don't stop it, so they
// were skipped, not decoded.
func TestLabelReadsOnlyTheIdAndIndex(t *testing.T) {
	params, _ := structpb.NewStruct(map[string]any{"a": []any{1.0, "x", map[string]any{"b": true}}})
	full, _ := proto.Marshal(&healsv1.TreatmentStep{TreatmentId: "t-1", StepIndex: 3, Remedy: "bump", Params: params, Nonce: []byte{1, 2}})
	if id, i := Label(full); id != "t-1" || i != 3 {
		t.Fatalf("full step: %q %d", id, i)
	}

	// Field 6 (params) holding bytes that are not a Struct: a full decode
	// fails, Label doesn't look inside.
	var b []byte
	b = protowire.AppendTag(b, 6, protowire.BytesType)
	b = protowire.AppendBytes(b, []byte{0xff, 0xff, 0xff})
	b = protowire.AppendTag(b, 1, protowire.BytesType)
	b = protowire.AppendString(b, "t-2")
	b = protowire.AppendTag(b, 2, protowire.VarintType)
	b = protowire.AppendVarint(b, 7)
	if proto.Unmarshal(b, &healsv1.TreatmentStep{}) == nil {
		t.Fatal("the payload should not decode in full")
	}
	if id, i := Label(b); id != "t-2" || i != 7 {
		t.Fatalf("bad params: %q %d", id, i)
	}
	if r := busy(&healsv1.SignedEnvelope{Payload: b}); r.GetTreatmentId() != "t-2" || r.GetStepIndex() != 7 {
		t.Fatalf("busy: %v", r)
	}

	for _, bad := range [][]byte{nil, {0xff}, {0x0a, 0x05, 'a'}} {
		if id, i := Label(bad); id != "" || i != 0 {
			t.Fatalf("%x: %q %d", bad, id, i)
		}
	}
}

// Label stops after MaxLabelFields fields, so a payload of thousands of
// tiny fields costs no more to refuse than a real step.
func TestLabelReadsABoundedNumberOfFields(t *testing.T) {
	var b []byte
	for range MaxLabelFields {
		b = protowire.AppendTag(b, 9, protowire.VarintType)
		b = protowire.AppendVarint(b, 1)
	}
	b = protowire.AppendTag(b, 1, protowire.BytesType)
	b = protowire.AppendString(b, "past-the-bound")
	if id, _ := Label(b); id != "" {
		t.Fatalf("read %q past %d fields", id, MaxLabelFields)
	}
	// Within the bound it is read.
	b = append(protowire.AppendString(protowire.AppendTag(nil, 1, protowire.BytesType), "first"), b...)
	if id, _ := Label(b); id != "first" {
		t.Fatalf("id %q", id)
	}
}
