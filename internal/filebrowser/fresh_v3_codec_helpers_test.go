package filebrowser

import (
	"bytes"
	"context"
	"encoding/json"
	"unicode/utf8"

	"happy.local/happy/internal/jsonbound"
)

// This codec exists only in _test.go and has no caller outside an explicit
// test constructor. It embeds one authoritative current file state. Reserved
// empty sections exercise the format sentinel without proposing folder data.
type freshV3Current struct {
	FileSchema     int          `json:"fileSchema"`
	StoreID        string       `json:"storeId"`
	Generation     uint64       `json:"generation"`
	CatalogVersion uint64       `json:"catalogVersion"`
	Records        []diskRecord `json:"records"`
	Stages         []diskStage  `json:"stages"`
	Intents        []diskIntent `json:"intents"`
}
type freshV3Media struct {
	Schema     int               `json:"schema"`
	Current    freshV3Current    `json:"current"`
	Evidence   []diskReceipt     `json:"legacyReceiptEvidence"`
	Folders    []json.RawMessage `json:"folders"`
	Placements []json.RawMessage `json:"placements"`
}

func freshV3Encode(d diskImage) ([]byte, error) {
	return json.Marshal(freshV3Media{3, freshV3Current{d.Schema, d.StoreID, d.Generation, d.CatalogVersion, d.Records, d.Stages, d.Intents},
		d.Receipts, []json.RawMessage{}, []json.RawMessage{}})
}
func freshV3Decode(raw []byte, id string) (ValidatedImage, error) {
	if len(raw) == 0 || len(raw) > MaxIndexBytes || !utf8.Valid(raw) || !jsonbound.ValidUnicodeEscapes(raw) {
		return ValidatedImage{}, invalid()
	}
	var x freshV3Media
	if json.Unmarshal(raw, &x) != nil || x.Schema != 3 || x.Folders == nil || len(x.Folders) != 0 || x.Placements == nil || len(x.Placements) != 0 {
		return ValidatedImage{}, invalid()
	}
	c := x.Current
	d := diskImage{c.FileSchema, c.StoreID, c.Generation, c.CatalogVersion, c.Records, c.Stages, c.Intents, x.Evidence}
	if err := validateDisk(d, id); err != nil {
		return ValidatedImage{}, err
	}
	canonical, e := freshV3Encode(d)
	if e != nil || !bytes.Equal(raw, canonical) {
		return ValidatedImage{}, invalid()
	}
	return ValidatedImage{image: d, raw: bytes.Clone(raw)}, nil
}
func freshV3TestOnlyFormat() privateIndexFormat {
	return privateIndexFormat{
		decode: freshV3Decode,
		encode: func(d diskImage) ([]byte, error) {
			if e := validateDisk(d, d.StoreID); e != nil {
				return nil, e
			}
			return freshV3Encode(d)
		},
		// Pessimistic duplicated reservation receipts are not a valid disk image.
		// Encode the exact same outer representation, but don't validate these.
		reserve: freshV3Encode,
		initial: FreshV3TestInitial,
	}
}
func OpenFreshV3TestCodec(s Storage, id string) (*Store, error) {
	return openWithFormat(s, id, freshV3TestOnlyFormat())
}
func InspectFreshV3TestCodec(ctx context.Context, s ReadStorage, id string) (Inspection, error) {
	v, e := inspectWithFormat(ctx, s, id, false, freshV3TestOnlyFormat())
	return v.result, e
}
func FreshV3TestInitial(id string) ([]byte, error) {
	raw, e := InitialImage(id)
	if e != nil {
		return nil, e
	}
	return FreshV3TestEscapedFixture(raw, id)
}

// Fixture materializer only. No product migration or original user inputs.
func FreshV3TestEscapedFixture(raw []byte, id string) ([]byte, error) {
	v, e := ValidateImage(raw, id)
	if e != nil {
		return nil, e
	}
	return freshV3Encode(v.image)
}
