package waf

import (
	"bytes"
	"encoding/json"
	"io"
	"mime"
	"net/url"
)

// Structural budgets complement Coraza's collection limits: never claim the
// uninspected tail was checked after its own argument/depth limits are reached.
func argumentsBudget(raw string) error {
	values, e := url.ParseQuery(raw)
	if e != nil {
		return ErrUnsupported
	}
	n := 0
	for _, vs := range values {
		n += len(vs)
		if n > 512 {
			return ErrBudget
		}
	}
	return nil
}
func bodyBudget(contentType string, body []byte) error {
	if len(body) == 0 {
		return nil
	}
	typ, _, e := mime.ParseMediaType(contentType)
	if contentType != "" && e != nil {
		return ErrUnsupported
	}
	if typ == "application/x-www-form-urlencoded" {
		return argumentsBudget(string(body))
	}
	if typ != "application/json" {
		return nil
	}
	if !json.Valid(body) {
		return ErrUnsupported
	}
	d := json.NewDecoder(bytes.NewReader(body))
	depth, tokens := 0, 0
	for {
		v, e := d.Token()
		if e == io.EOF {
			return nil
		}
		if e != nil {
			return ErrUnsupported
		}
		tokens++
		if tokens > 512 {
			return ErrBudget
		}
		if x, ok := v.(json.Delim); ok {
			if x == '{' || x == '[' {
				depth++
				if depth > 64 {
					return ErrBudget
				}
			} else {
				depth--
			}
		}
	}
}
