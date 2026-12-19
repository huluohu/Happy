package jsonbound

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
)

var ErrObject = errors.New("invalid closed JSON object")

// DecodeObject rejects duplicate, case-aliased and unknown fields before normal decoding.
func DecodeObject(raw []byte, fields map[string]bool, out any) error {
	d := json.NewDecoder(bytes.NewReader(raw))
	tok, e := d.Token()
	if e != nil || tok != json.Delim('{') {
		return ErrObject
	}
	seen := map[string]bool{}
	for d.More() {
		tok, e = d.Token()
		if e != nil {
			return ErrObject
		}
		k, ok := tok.(string)
		if !ok || seen[k] || !fields[k] {
			return ErrObject
		}
		seen[k] = true
		var v json.RawMessage
		if d.Decode(&v) != nil {
			return ErrObject
		}
	}
	if tok, e = d.Token(); e != nil || tok != json.Delim('}') {
		return ErrObject
	}
	var tail any
	if d.Decode(&tail) != io.EOF {
		return ErrObject
	}
	return json.Unmarshal(raw, out)
}
