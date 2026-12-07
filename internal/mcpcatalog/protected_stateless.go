package mcpcatalog

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"strconv"
	"strings"
)

// StatelessProtectedProtocol is a separately enrolled revision. Happy never
// probes a different protocol or resends a read when the result is uncertain.
const StatelessProtectedProtocol = "2026-07-28"

func pinnedStatelessRequest(body []byte) ([]byte, http.Header, string, error) {
	var request struct {
		JSONRPC string                     `json:"jsonrpc"`
		ID      int                        `json:"id"`
		Method  string                     `json:"method"`
		Params  map[string]json.RawMessage `json:"params"`
	}
	if json.Unmarshal(body, &request) != nil || request.JSONRPC != "2.0" || request.ID < 1 {
		return nil, nil, "", errReply
	}
	head := make(http.Header)
	head.Set("MCP-Protocol-Version", StatelessProtectedProtocol)
	head.Set("Mcp-Method", request.Method)
	switch request.Method {
	case "server/discover", "tools/list", "resources/list":
	case "tools/call", "resources/read":
		key := "name"
		if request.Method == "resources/read" {
			key = "uri"
		}
		var name string
		if json.Unmarshal(request.Params[key], &name) != nil ||
			(key == "name" && !ValidProtectedTool(name)) || (key == "uri" && !safeResourceIdentifier(name)) {
			return nil, nil, "", errReply
		}
		head.Set("Mcp-Name", protectedStatelessHeaderValue(name))
	default:
		return nil, nil, "", errReply
	}
	if request.Params == nil {
		request.Params = make(map[string]json.RawMessage, 1)
	}
	if request.Params["_meta"] != nil || request.Params["inputResponses"] != nil || request.Params["requestState"] != nil {
		return nil, nil, "", errReply
	}
	meta := `{"io.modelcontextprotocol/protocolVersion":"2026-07-28","io.modelcontextprotocol/clientCapabilities":{},"io.modelcontextprotocol/clientInfo":{"name":"Happy","version":"1"}`
	if request.Method == "tools/call" {
		meta += `,"progressToken":` + strconv.Itoa(request.ID)
	}
	request.Params["_meta"] = json.RawMessage(meta + "}")
	b, e := json.Marshal(request)
	return b, head, request.Method, e
}

func protectedStatelessHeaderValue(s string) string {
	if strings.HasPrefix(s, "=?base64?") || strings.TrimSpace(s) != s || strings.ContainsFunc(s, func(r rune) bool { return r < 32 || r > 126 }) {
		return "=?base64?" + base64.StdEncoding.EncodeToString([]byte(s)) + "?="
	}
	return s
}

// Accept only complete, closed results. Provider hints and cache policy are
// never exposed or written. Any MRTR result stops here without sending input.
func statelessProtectedResult(raw json.RawMessage, method string) (json.RawMessage, error) {
	kinds := map[string]byte{
		"resultType": '"', "_meta": '{',
	}
	switch method {
	case "server/discover":
		kinds["supportedVersions"], kinds["capabilities"], kinds["instructions"] = '[', '{', '"'
		kinds["ttlMs"], kinds["cacheScope"] = 'n', '"'
	case "tools/list":
		kinds["tools"], kinds["nextCursor"], kinds["ttlMs"], kinds["cacheScope"] = '[', '"', 'n', '"'
	case "tools/call":
		kinds["content"], kinds["isError"] = '[', 'b'
	case "resources/list":
		kinds["resources"], kinds["nextCursor"], kinds["ttlMs"], kinds["cacheScope"] = '[', '"', 'n', '"'
	case "resources/read":
		kinds["contents"], kinds["ttlMs"], kinds["cacheScope"] = '[', 'n', '"'
	default:
		return nil, errReply
	}
	fields, e := exactTemplateObject(raw, kinds)
	if e != nil || string(fields["resultType"]) != `"complete"` {
		return nil, errReply
	}
	delete(fields, "resultType")
	delete(fields, "ttlMs")
	delete(fields, "cacheScope")
	return json.Marshal(fields)
}

func statelessCapabilitySupported(raw json.RawMessage, capability string, missing error) error {
	fields, e := exactTemplateObject(raw, map[string]byte{"supportedVersions": '[', "capabilities": '{', "instructions": '"', "_meta": '{'})
	var versions []string
	if e != nil || json.Unmarshal(fields["supportedVersions"], &versions) != nil || len(versions) > 16 {
		return errVersion
	}
	found := false
	seen := make(map[string]bool, len(versions))
	for _, v := range versions {
		if len(v) != len(StatelessProtectedProtocol) || seen[v] {
			return errVersion
		}
		seen[v] = true
		found = found || v == StatelessProtectedProtocol
	}
	if !found {
		return errVersion
	}
	return requireStandardCapability(bytes.TrimSpace(fields["capabilities"]), capability, missing)
}
