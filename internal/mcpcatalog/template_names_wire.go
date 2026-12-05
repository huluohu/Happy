package mcpcatalog

import (
	"bytes"
	"encoding/json"
	"io"
	"math"
	"strings"
	"unicode/utf8"
)

// Limit exact-key handling to the new mode. All objects examined here are
// already bounded by the transport's response cap. Standard opaque metadata
// is checked as a JSON value of the declared outer type, then ignored.
var templateEnvelopeKinds = map[string]byte{
	"jsonrpc": '"', "id": 'n', "result": '{', "method": '"', "params": '{',
}
var templatePageKinds = map[string]byte{
	"resultType": '"', "resourceTemplates": '[', "nextCursor": '"',
	"ttlMs": 'n', "cacheScope": '"', "_meta": '{',
}
var templateDescriptorKinds = map[string]byte{
	"name": '"', "uriTemplate": '"', "title": '"', "description": '"',
	"mimeType": '"', "icons": '[', "annotations": '{', "_meta": '{',
}

func exactTemplateObject(raw []byte, allowed map[string]byte) (map[string]json.RawMessage, error) {
	if !utf8.Valid(raw) {
		return nil, errReply
	}
	d := json.NewDecoder(bytes.NewReader(raw))
	start, err := d.Token()
	if err != nil || start != json.Delim('{') {
		return nil, errReply
	}
	fields := make(map[string]json.RawMessage, len(allowed))
	for d.More() {
		token, err := d.Token()
		key, ok := token.(string)
		kind, known := allowed[key]
		if err != nil || !ok || !known || fields[key] != nil {
			return nil, errReply
		}
		var value json.RawMessage
		if d.Decode(&value) != nil || len(value) == 0 {
			return nil, errReply
		}
		if kind == 'b' {
			if string(value) != "true" && string(value) != "false" {
				return nil, errReply
			}
		} else if kind == 'n' {
			if value[0] != '-' && (value[0] < '0' || value[0] > '9') {
				return nil, errReply
			}
		} else if value[0] != kind {
			return nil, errReply
		}
		fields[key] = value
	}
	end, err := d.Token()
	if err != nil || end != json.Delim('}') {
		return nil, errReply
	}
	if _, err = d.Token(); err != io.EOF {
		return nil, errReply
	}
	return fields, nil
}

func decodeTemplateRPC(raw []byte) (rpcReply, error) {
	fields, err := exactTemplateObject(raw, templateEnvelopeKinds)
	var version string
	if err != nil || json.Unmarshal(fields["jsonrpc"], &version) != nil || version != "2.0" {
		return rpcReply{}, errReply
	}
	if fields["method"] != nil {
		var method string
		if fields["id"] != nil || fields["result"] != nil ||
			json.Unmarshal(fields["method"], &method) != nil || !strings.HasPrefix(method, "notifications/") {
			return rpcReply{}, errReply
		}
		// The stream handler may ignore canonical notifications, but never
		// uses their optional params or treats them as a response.
		return rpcReply{JSONRPC: version, Method: method}, nil
	}
	if fields["id"] == nil || fields["result"] == nil || fields["params"] != nil {
		return rpcReply{}, errReply
	}
	return rpcReply{JSONRPC: version, ID: fields["id"], Result: fields["result"]}, nil
}

type resourceTemplateNamesPage struct {
	names   []string
	limited bool
}

func (p *resourceTemplateNamesPage) UnmarshalJSON(raw []byte) error {
	fields, err := exactTemplateObject(raw, templatePageKinds)
	var resultType, cacheScope, nextCursor string
	var ttl float64
	var templates []json.RawMessage
	if err != nil ||
		json.Unmarshal(fields["resultType"], &resultType) != nil || resultType != "complete" ||
		json.Unmarshal(fields["cacheScope"], &cacheScope) != nil || (cacheScope != "public" && cacheScope != "private") ||
		json.Unmarshal(fields["ttlMs"], &ttl) != nil || ttl < 0 || math.IsInf(ttl, 0) ||
		json.Unmarshal(fields["resourceTemplates"], &templates) != nil || templates == nil {
		return errReply
	}
	if fields["nextCursor"] != nil && json.Unmarshal(fields["nextCursor"], &nextCursor) != nil {
		return errReply
	}
	limited := len(templates) > maxItems || nextCursor != ""
	seen := make(map[string]bool, maxItems)
	var names []string
	for i, raw := range templates {
		item, err := exactTemplateObject(raw, templateDescriptorKinds)
		var name, uriTemplate string
		if err != nil || json.Unmarshal(item["name"], &name) != nil ||
			json.Unmarshal(item["uriTemplate"], &uriTemplate) != nil || strings.TrimSpace(uriTemplate) == "" {
			return errReply
		}
		// Validate descriptor shape across the bounded response, but only
		// ever consider names from its first 32 items.
		if i >= maxItems {
			continue
		}
		row, valid := display(Entry{Name: name})
		if !valid || seen[row.Name] {
			limited = true
			continue
		}
		seen[row.Name] = true
		names = append(names, row.Name)
	}
	p.names, p.limited = names, limited
	return nil
}
