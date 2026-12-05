package mcpstdio

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"math/big"
	"regexp"
	"unicode/utf8"
)

const maxLine = 64 << 10

var integerID = regexp.MustCompile(`^-?(0|[1-9][0-9]*)$`)

// Decode tokens rather than unmarshal into maps: duplicate keys cannot erase
// the first authorization-bearing value. All nested values share a depth bound.
func strictJSON(raw []byte) (any, error) {
	if !utf8.Valid(raw) {
		return nil, errors.New("invalid_utf8")
	}
	d := json.NewDecoder(bytes.NewReader(raw))
	d.UseNumber()
	var value func(int) (any, error)
	value = func(depth int) (any, error) {
		if depth > 24 {
			return nil, errors.New("depth")
		}
		tok, e := d.Token()
		if e != nil {
			return nil, e
		}
		delim, ok := tok.(json.Delim)
		if !ok {
			return tok, nil
		}
		switch delim {
		case '{':
			m := map[string]any{}
			for d.More() {
				k, e := d.Token()
				if e != nil {
					return nil, e
				}
				s, ok := k.(string)
				if !ok {
					return nil, errors.New("key")
				}
				if _, exists := m[s]; exists {
					return nil, errors.New("duplicate")
				}
				v, e := value(depth + 1)
				if e != nil {
					return nil, e
				}
				m[s] = v
			}
			_, e = d.Token()
			return m, e
		case '[':
			a := []any{}
			for d.More() {
				v, e := value(depth + 1)
				if e != nil {
					return nil, e
				}
				a = append(a, v)
			}
			_, e = d.Token()
			return a, e
		}
		return nil, errors.New("delimiter")
	}
	v, e := value(0)
	if e != nil {
		return nil, e
	}
	if _, e = d.Token(); e != io.EOF {
		return nil, errors.New("trailing")
	}
	return v, nil
}
func only(m map[string]any, keys ...string) bool {
	for k := range m {
		found := false
		for _, want := range keys {
			if k == want {
				found = true
			}
		}
		if !found {
			return false
		}
	}
	return true
}
func idKey(id any) (string, bool) {
	switch v := id.(type) {
	case string:
		if len(v) > 256 {
			return "", false
		}
		return "s:" + v, true
	case json.Number:
		if len(v) > 256 || !integerID.MatchString(string(v)) {
			return "", false
		}
		n, ok := new(big.Int).SetString(string(v), 10)
		if !ok {
			return "", false
		}
		return "n:" + n.String(), true
	}
	return "", false
}
func rpcError(id any, code int, message string, data any) map[string]any {
	e := map[string]any{"code": code, "message": message}
	if data != nil {
		e["data"] = data
	}
	return map[string]any{"jsonrpc": "2.0", "id": id, "error": e}
}
func response(id any, result any) map[string]any {
	return map[string]any{"jsonrpc": "2.0", "id": id, "result": result}
}
func validateMeta(params map[string]any) (int, string, any) {
	meta, ok := params["_meta"].(map[string]any)
	if !ok {
		return -32602, "Invalid params", nil
	}
	version, ok := meta["io.modelcontextprotocol/protocolVersion"].(string)
	if !ok || len(version) > 64 {
		return -32602, "Invalid params", nil
	}
	if _, ok := meta["io.modelcontextprotocol/clientCapabilities"].(map[string]any); !ok {
		return -32602, "Invalid params", nil
	}
	if v, exists := meta["io.modelcontextprotocol/clientInfo"]; exists {
		m, ok := v.(map[string]any)
		if !ok {
			return -32602, "Invalid params", nil
		}
		for _, key := range []string{"name", "version"} {
			if _, ok := m[key].(string); !ok {
				return -32602, "Invalid params", nil
			}
		}
	}
	if version != ProtocolVersion {
		return -32022, "Unsupported protocol version", map[string]any{"supported": []string{ProtocolVersion}, "requested": version}
	}
	return 0, "", nil
}
