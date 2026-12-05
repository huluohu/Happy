package webdavservice

import (
	"bytes"
	"encoding/json"
	"io"
	"reflect"
	"unicode/utf8"

	"happy.local/happy/internal/jsonbound"
)

// exactJSON validates one bounded state document before assignment. Token
// parsing retains duplicate-key evidence at every depth, including map keys.
// Canonical round-trip comparison rejects case aliases, omitted/unknown fields,
// invalid scalar representations and shape/nullability differences without
// letting encoding/json's permissive field matcher define the disk contract.
// Whitespace, object order and equivalent JSON string escapes remain accepted.
func exactJSON(raw []byte, out any) error {
	if len(raw) == 0 || len(raw) > 1<<20 || !utf8.Valid(raw) || !jsonbound.ValidUnicodeEscapes(raw) {
		return ErrUnavailable
	}
	node, e := jsonTree(raw)
	if e != nil {
		return e
	}
	value := reflect.ValueOf(out)
	if value.Kind() != reflect.Pointer || value.IsNil() {
		return ErrUnavailable
	}
	detached := reflect.New(value.Elem().Type())
	if json.Unmarshal(raw, detached.Interface()) != nil {
		return ErrUnavailable
	}
	canonical, e := json.Marshal(detached.Interface())
	if e != nil {
		return ErrUnavailable
	}
	normalized, e := jsonTree(canonical)
	if e != nil || !reflect.DeepEqual(node, normalized) {
		return ErrUnavailable
	}
	value.Elem().Set(detached.Elem())
	return nil
}
func jsonTree(raw []byte) (any, error) {
	d := json.NewDecoder(bytes.NewReader(raw))
	d.UseNumber()
	budget := 100000
	node, e := readJSONNode(d, 0, &budget)
	if e != nil {
		return nil, e
	}
	if _, e = d.Token(); e != io.EOF {
		return nil, ErrUnavailable
	}
	return node, nil
}
func readJSONNode(d *json.Decoder, depth int, budget *int) (any, error) {
	*budget--
	if depth > 32 || *budget < 0 {
		return nil, ErrUnavailable
	}
	token, e := d.Token()
	if e != nil {
		return nil, ErrUnavailable
	}
	delim, ok := token.(json.Delim)
	if !ok {
		return token, nil
	}
	switch delim {
	case '{':
		m := map[string]any{}
		for d.More() {
			token, e := d.Token()
			if e != nil {
				return nil, ErrUnavailable
			}
			key, ok := token.(string)
			if !ok {
				return nil, ErrUnavailable
			}
			if _, exists := m[key]; exists {
				return nil, ErrUnavailable
			}
			v, e := readJSONNode(d, depth+1, budget)
			if e != nil {
				return nil, e
			}
			m[key] = v
		}
		end, e := d.Token()
		if e != nil || end != json.Delim('}') {
			return nil, ErrUnavailable
		}
		return m, nil
	case '[':
		a := []any{}
		for d.More() {
			v, e := readJSONNode(d, depth+1, budget)
			if e != nil {
				return nil, e
			}
			a = append(a, v)
		}
		end, e := d.Token()
		if e != nil || end != json.Delim(']') {
			return nil, ErrUnavailable
		}
		return a, nil
	default:
		return nil, ErrUnavailable
	}
}
