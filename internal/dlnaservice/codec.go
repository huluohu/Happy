package dlnaservice

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
)

// Closed DTO decoding preserves approval semantics across persisted snapshots and
// typed management adapters: no duplicate, unknown or case-aliased config fields.
func exactJSON(raw []byte, fields []string, out any) error {
	allowed := map[string]bool{}
	for _, f := range fields {
		allowed[f] = true
	}
	d := json.NewDecoder(bytes.NewReader(raw))
	tok, e := d.Token()
	if e != nil || tok != json.Delim('{') {
		return errors.New("dlna_invalid_json")
	}
	seen := map[string]bool{}
	for d.More() {
		key, e := d.Token()
		if e != nil {
			return e
		}
		k, ok := key.(string)
		if !ok || !allowed[k] || seen[k] {
			return errors.New("dlna_invalid_json")
		}
		seen[k] = true
		var value json.RawMessage
		if e = d.Decode(&value); e != nil {
			return e
		}
		if bytes.Equal(bytes.TrimSpace(value), []byte("null")) && k != "Network" && k != "SSDP" && k != "AllowedClients" && k != "EventTargets" && k != "NotifyTargets" {
			return errors.New("dlna_invalid_json")
		}
	}
	if tok, e = d.Token(); e != nil || tok != json.Delim('}') {
		return errors.New("dlna_invalid_json")
	}
	var extra any
	if d.Decode(&extra) != io.EOF {
		return errors.New("dlna_invalid_json")
	}
	return json.Unmarshal(raw, out)
}
func (c *Config) UnmarshalJSON(raw []byte) error {
	type plain Config
	var v plain
	if e := exactJSON(raw, []string{"Network", "ApprovedNetworkDigest", "DeviceID", "FriendlyName", "GroupByMediaType", "HTTPListen", "AdvertiseURL", "ApprovedShareID", "ApprovedDigest", "AllowedClients", "EventTargets", "SSDP", "Limits"}, &v); e != nil {
		return e
	}
	*c = Config(v)
	return nil
}
func (c *Limits) UnmarshalJSON(raw []byte) error {
	type plain Limits
	var v plain
	if e := exactJSON(raw, []string{"MaxSnapshotBytes", "MaxItems", "MaxConcurrent", "MaxSOAPBytes", "RequestTimeout", "IdleTimeout"}, &v); e != nil {
		return e
	}
	*c = Limits(v)
	return nil
}
func (c *NetworkScope) UnmarshalJSON(raw []byte) error {
	type plain NetworkScope
	var v plain
	if e := exactJSON(raw, []string{"InterfaceName", "InterfaceIndex", "InterfaceAddress", "MulticastGroup"}, &v); e != nil {
		return e
	}
	*c = NetworkScope(v)
	return nil
}
func (c *SSDPConfig) UnmarshalJSON(raw []byte) error {
	type plain SSDPConfig
	var v plain
	if e := exactJSON(raw, []string{"MulticastTTL", "Multicast", "Listen", "NotifyTargets", "MaxAge"}, &v); e != nil {
		return e
	}
	*c = SSDPConfig(v)
	return nil
}
func (c *Resource) UnmarshalJSON(raw []byte) error {
	type plain Resource
	var v plain
	if e := exactJSON(raw, []string{"ID", "Version", "Title", "MIME", "Size", "ETag", "Modified"}, &v); e != nil {
		return e
	}
	*c = Resource(v)
	return nil
}
