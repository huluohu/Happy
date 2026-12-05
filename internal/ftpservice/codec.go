package ftpservice

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
)

func (c *Config) UnmarshalJSON(raw []byte) error {
	keys := []string{"ControlListen", "PassiveFirst", "PassiveLast", "AllowedClients", "ServiceID", "ImplicitTLS", "MaxSessions", "IdleTimeout", "TransferTimeout", "SessionTimeout"}
	d := json.NewDecoder(bytes.NewReader(raw))
	t, e := d.Token()
	if e != nil || t != json.Delim('{') {
		return ErrPolicy
	}
	seen := map[string]bool{}
	for d.More() {
		t, e = d.Token()
		if e != nil {
			return e
		}
		key, ok := t.(string)
		allowed := false
		for _, k := range keys {
			allowed = allowed || key == k
		}
		if !ok || !allowed || seen[key] {
			return ErrPolicy
		}
		seen[key] = true
		var v json.RawMessage
		if d.Decode(&v) != nil || bytes.Equal(bytes.TrimSpace(v), []byte("null")) {
			return ErrPolicy
		}
	}
	if _, e = d.Token(); e != nil {
		return e
	}
	if len(seen) != len(keys) {
		return ErrPolicy
	}
	var extra any
	if e = d.Decode(&extra); !errors.Is(e, io.EOF) {
		return ErrPolicy
	}
	type plain Config
	return json.Unmarshal(raw, (*plain)(c))
}
