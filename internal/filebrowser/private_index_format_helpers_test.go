package filebrowser

import (
	"bytes"
	"context"
	"encoding/json"
	"sync/atomic"
)

var testIndexPrefix = []byte("pure isolated test index representation\n")

type SeamTestCounters struct {
	Decode, Encode, Reserve   atomic.Int64
	EmptyEncodeAt             atomic.Int64
	EmptyReserve, FailInitial atomic.Bool
}

func WrappedTestMedia(raw []byte) []byte {
	return append(bytes.Clone(testIndexPrefix), raw...)
}

func seamTestFormat(c *SeamTestCounters) privateIndexFormat {
	return privateIndexFormat{
		decode: func(raw []byte, s string) (ValidatedImage, error) {
			c.Decode.Add(1)
			if !bytes.HasPrefix(raw, testIndexPrefix) {
				return ValidatedImage{}, invalid()
			}
			return ValidateImage(raw[len(testIndexPrefix):], s)
		},
		encode: func(d diskImage) ([]byte, error) {
			if n := c.Encode.Add(1); c.EmptyEncodeAt.Load() == n {
				return nil, nil
			}
			raw, e := encodeDisk(d)
			if e != nil {
				return nil, e
			}
			return WrappedTestMedia(raw), nil
		},
		reserve: func(d diskImage) ([]byte, error) {
			c.Reserve.Add(1)
			if c.EmptyReserve.Load() {
				return nil, nil
			}
			raw, e := json.Marshal(d)
			if e != nil {
				return nil, e
			}
			return WrappedTestMedia(raw), nil
		},
		initial: func(s string) ([]byte, error) {
			if c.FailInitial.Load() {
				return nil, invalid()
			}
			raw, e := InitialImage(s)
			if e != nil {
				return nil, e
			}
			return WrappedTestMedia(raw), nil
		},
	}
}
func OpenWithSeamTestCodec(s Storage, id string, c *SeamTestCounters) (*Store, error) {
	return openWithFormat(s, id, seamTestFormat(c))
}
func InspectWithSeamTestCodec(ctx context.Context, s ReadStorage, id string, c *SeamTestCounters) (Inspection, error) {
	f := seamTestFormat(c)
	v, e := inspectWithIndexReader(ctx, s, id, false, privateIndexReader{decode: f.decode, initial: f.initial})
	return v.result, e
}
