package autoddnsmodel

import (
	"bytes"
	"encoding/json"
	"happy.local/happy/internal/jsonbound"
	"reflect"
	"strings"
	"unicode/utf8"
)

// Separate fixed-width pure representations. These do not allocate durable
// capacity or authorize dropping an unknown record. Actual store pairing is external.
const RunSlotBytes = 4096
const FenceSlotBytes = 4096

type runSlotWire struct {
	Format  int          `json:"format"`
	Kind    string       `json:"kind"`
	Record  *RunEvidence `json:"record"`
	Padding string       `json:"padding"`
}
type fenceSlotWire struct {
	Format  int        `json:"format"`
	Kind    string     `json:"kind"`
	Record  *FullFence `json:"record"`
	Padding string     `json:"padding"`
}

func runShape(r RunEvidence) error {
	e := Evidence{Run: r}
	if r.Phase == "patch_prepared" {
		e.Fence = &FullFence{State: "reserved", Run: r}
	} else if r.Status == "unknown" {
		e.Fence = &FullFence{State: "unknown", Run: r}
	}
	// Synthesizing the counterpart checks shape only; real paired storage must
	// prove that counterpart exists and is uniquely associated with this record.
	return ValidateEvidence(e)
}
func fenceShape(f FullFence) error {
	if f.State != "reserved" && f.State != "unknown" {
		return ErrInvalid
	}
	return ValidateEvidence(Evidence{Run: f.Run, Fence: &f})
}
func EncodeRunSlot(r *RunEvidence) ([]byte, error) {
	if r != nil && runShape(*r) != nil {
		return nil, ErrInvalid
	}
	w := runSlotWire{Format: 1, Kind: "run", Record: r}
	b, e := json.Marshal(w)
	if e != nil || len(b) > RunSlotBytes {
		return nil, ErrInvalid
	}
	w.Padding = strings.Repeat(" ", RunSlotBytes-len(b))
	b, e = json.Marshal(w)
	if e != nil || len(b) != RunSlotBytes {
		return nil, ErrInvalid
	}
	return b, nil
}
func EncodeFenceSlot(f *FullFence) ([]byte, error) {
	if f != nil && fenceShape(*f) != nil {
		return nil, ErrInvalid
	}
	w := fenceSlotWire{Format: 1, Kind: "fence", Record: f}
	b, e := json.Marshal(w)
	if e != nil || len(b) > FenceSlotBytes {
		return nil, ErrInvalid
	}
	w.Padding = strings.Repeat(" ", FenceSlotBytes-len(b))
	b, e = json.Marshal(w)
	if e != nil || len(b) != FenceSlotBytes {
		return nil, ErrInvalid
	}
	return b, nil
}
func paddingOnlySpaces(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] != ' ' {
			return false
		}
	}
	return true
}
func slotSyntax(b []byte, t reflect.Type, size int) bool {
	return len(b) == size && utf8.Valid(b) && jsonbound.ValidUnicodeEscapes(b) && exactShape(b, t)
}
func DecodeRunSlot(b []byte) (*RunEvidence, error) {
	var w runSlotWire
	if !slotSyntax(b, reflect.TypeOf(w), RunSlotBytes) || json.Unmarshal(b, &w) != nil || w.Format != 1 || w.Kind != "run" || !paddingOnlySpaces(w.Padding) {
		return nil, ErrInvalid
	}
	canonical, e := EncodeRunSlot(w.Record)
	if e != nil || !bytes.Equal(canonical, b) {
		return nil, ErrInvalid
	}
	return w.Record, nil
}
func DecodeFenceSlot(b []byte) (*FullFence, error) {
	var w fenceSlotWire
	if !slotSyntax(b, reflect.TypeOf(w), FenceSlotBytes) || json.Unmarshal(b, &w) != nil || w.Format != 1 || w.Kind != "fence" || !paddingOnlySpaces(w.Padding) {
		return nil, ErrInvalid
	}
	canonical, e := EncodeFenceSlot(w.Record)
	if e != nil || !bytes.Equal(canonical, b) {
		return nil, ErrInvalid
	}
	return w.Record, nil
}
