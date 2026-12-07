package mcpcatalog

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"mime"
	"net/http"
	"regexp"
	"strconv"
	"strings"
	"time"
)

// Each Streamable HTTP revision is opt-in and pinned to the configured
// session. An alternate version is never tried after a failure.
const StandardToolCatalogProtocol = "2025-11-25"
const standardJuneProtocol = "2025-06-18"

var standardSessionID = regexp.MustCompile(`^[!-~]{1,192}$`)

func ValidProtectedProtocol(protocol string) bool {
	return protocol == "" || isStandardProtectedProtocol(protocol)
}

func isStandardProtectedProtocol(protocol string) bool {
	return protocol == StandardToolCatalogProtocol || protocol == standardJuneProtocol || protocol == StatelessProtectedProtocol
}

type standardMCPExchange struct {
	client   *http.Client
	target   string
	token    string
	session  string
	protocol string
}

func (m *standardMCPExchange) request(ctx context.Context, method string, body []byte, initialized bool) (*http.Response, error) {
	return m.send(ctx, method, body, initialized, nil)
}

func (m *standardMCPExchange) send(ctx context.Context, method string, body []byte, initialized bool, extra http.Header) (*http.Response, error) {
	request, e := http.NewRequestWithContext(ctx, method, m.target, bytes.NewReader(body))
	if e != nil {
		return nil, errReply
	}
	request.Header.Set("Authorization", "Bearer "+m.token)
	request.Header.Set("Accept", "application/json, text/event-stream")
	if method == http.MethodPost {
		request.Header.Set("Content-Type", "application/json")
	}
	if extra != nil {
		for k, v := range extra {
			request.Header[k] = v
		}
	} else if initialized {
		request.Header.Set("MCP-Protocol-Version", m.protocol)
		if m.session != "" {
			request.Header.Set("MCP-Session-Id", m.session)
		}
	}
	response, e := m.client.Do(request)
	if e != nil {
		return nil, errUnavailable
	}
	if response.StatusCode == http.StatusUnauthorized {
		// Do not read provider-controlled auth error details, renegotiate,
		// refresh, or retry. Tools/call still reports uncertainty after dispatch.
		response.Body.Close()
		return nil, ErrProtectedCredentialsRejected
	}
	return response, nil
}

func (m *standardMCPExchange) read(ctx context.Context, body []byte, requestID string, initialized bool) (json.RawMessage, string, error) {
	var headers http.Header
	var method string
	if m.protocol == StatelessProtectedProtocol {
		var err error
		body, headers, method, err = pinnedStatelessRequest(body)
		if err != nil {
			return nil, "", err
		}
	}
	r, e := m.send(ctx, http.MethodPost, body, initialized, headers)
	if e != nil {
		return nil, "", e
	}
	defer r.Body.Close()
	t, _, e := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if r.StatusCode != 200 || e != nil || r.Header.Get("Content-Encoding") != "" ||
		r.ContentLength > maxReply {
		return nil, "", errReply
	}
	sessions := r.Header.Values("MCP-Session-Id")
	var sid string
	if len(sessions) > 0 {
		if m.protocol == StatelessProtectedProtocol || len(sessions) != 1 || !standardSessionID.MatchString(sessions[0]) ||
			strings.Contains(sessions[0], m.token) || initialized && sessions[0] != m.session {
			return nil, "", errReply
		}
		sid = sessions[0]
	}
	var reply rpcReply
	switch t {
	case "application/json":
		raw, readErr := io.ReadAll(io.LimitReader(r.Body, maxReply+1))
		if readErr != nil || len(raw) > maxReply {
			return nil, "", errReply
		}
		reply, e = decodeTemplateRPC(raw)
	case "text/event-stream":
		reply, e = readEventReplyWith(r.Body, func(raw []byte) (rpcReply, error) {
			if len(bytes.TrimSpace(raw)) == 0 {
				// A Streamable HTTP priming event may carry an ID and empty data.
				return rpcReply{JSONRPC: "2.0", Method: "notifications/_empty"}, nil
			}
			return decodeTemplateRPC(raw)
		})
	default:
		return nil, "", errReply
	}
	if e != nil || ctx.Err() != nil || string(reply.ID) != requestID || reply.Result == nil {
		return nil, "", errReply
	}
	if method != "" {
		result, err := statelessProtectedResult(reply.Result, method)
		return result, "", err
	}
	return reply.Result, sid, nil
}

func (m *standardMCPExchange) ready(ctx context.Context) error {
	r, e := m.request(ctx, http.MethodPost, []byte(`{"jsonrpc":"2.0","method":"notifications/initialized"}`), true)
	if e != nil {
		return e
	}
	defer r.Body.Close()
	body, e := io.ReadAll(io.LimitReader(r.Body, 1))
	if r.StatusCode != 202 || e != nil || len(body) != 0 || r.Header.Get("Content-Encoding") != "" {
		return errReply
	}
	return nil
}

func (m *standardMCPExchange) end(ctx context.Context) {
	if m.session == "" || ctx.Err() != nil {
		return
	}
	closeCtx, cancel := context.WithTimeout(ctx, 500*time.Millisecond)
	defer cancel()
	if r, e := m.request(closeCtx, http.MethodDelete, nil, true); e == nil {
		r.Body.Close()
	}
}

func standardCapabilitySupported(raw []byte, protocol, capability string, missing error) error {
	fields, e := exactTemplateObject(raw, map[string]byte{
		"protocolVersion": '"', "capabilities": '{', "serverInfo": '{', "instructions": '"', "_meta": '{',
	})
	if e != nil || string(fields["protocolVersion"]) != strconv.Quote(protocol) || fields["serverInfo"] == nil {
		return errVersion
	}
	return requireStandardCapability(fields["capabilities"], capability, missing)
}

func requireStandardCapability(raw json.RawMessage, capability string, missing error) error {
	var capabilities map[string]json.RawMessage
	if json.Unmarshal(raw, &capabilities) != nil {
		return missing
	}
	// A duplicate capability declaration or a non-object cannot authorize a list.
	d := json.NewDecoder(bytes.NewReader(raw))
	if _, e := d.Token(); e != nil {
		return missing
	}
	seen := map[string]bool{}
	for d.More() {
		key, x := d.Token()
		label, valid := key.(string)
		var val json.RawMessage
		if x != nil || !valid || seen[label] || d.Decode(&val) != nil {
			return missing
		}
		seen[label] = true
	}
	value := bytes.TrimSpace(capabilities[capability])
	if len(value) == 0 || value[0] != '{' {
		return missing
	}
	return nil
}

func standardToolsPage(raw []byte) ([]json.RawMessage, string, error) {
	page, e := exactTemplateObject(raw, map[string]byte{"tools": '[', "nextCursor": '"', "_meta": '{'})
	var tools []json.RawMessage
	var cursor string
	if e != nil || json.Unmarshal(page["tools"], &tools) != nil || tools == nil ||
		(page["nextCursor"] != nil && json.Unmarshal(page["nextCursor"], &cursor) != nil) {
		return nil, "", errReply
	}
	return tools, cursor, nil
}

func appendStandardToolNames(names []string, tools []json.RawMessage, seen map[string]bool, secrets ...string) ([]string, bool) {
	limited := false
	for _, data := range tools {
		row, e := exactTemplateObject(data, map[string]byte{
			"name": '"', "inputSchema": '{', "outputSchema": '{', "annotations": '{',
			"description": '"', "title": '"', "icons": '[', "_meta": '{', "execution": '{',
		})
		var name string
		if e != nil || json.Unmarshal(row["name"], &name) != nil || !toolName.MatchString(name) ||
			!headerFreeToolSchema(row["inputSchema"]) || seen[name] {
			limited = true
			continue
		}
		sensitive := false
		for _, secret := range secrets {
			sensitive = sensitive || (secret != "" && strings.Contains(name, secret))
		}
		if sensitive {
			limited = true
			continue
		}
		seen[name] = true
		names = append(names, name)
	}
	return names, limited
}

func (p *ProtectedCatalog) withStandardTools(ctx context.Context, use func(context.Context, *standardMCPExchange, json.RawMessage) error) error {
	return p.withStandardCapability(ctx, "tools", errTools, func(ctx context.Context, m *standardMCPExchange) error {
		list, _, e := m.read(ctx, []byte(`{"jsonrpc":"2.0","id":2,"method":"tools/list"}`), "2", true)
		if e != nil {
			return e
		}
		return use(ctx, m, list)
	})
}

func (p *ProtectedCatalog) withStandardCapability(ctx context.Context, capability string, missing error, use func(context.Context, *standardMCPExchange) error) error {
	if ctx == nil || ctx.Err() != nil {
		return errUnavailable
	}
	ctx, cancel := context.WithTimeout(ctx, 4*time.Second)
	defer cancel()
	client, closeTransport := p.makeClient()
	defer closeTransport()
	if !isStandardProtectedProtocol(p.protocol) {
		return errVersion
	}
	m := standardMCPExchange{client: client, target: p.endpoint, token: p.token, protocol: p.protocol}
	if m.protocol == StatelessProtectedProtocol {
		discovery, _, err := m.read(ctx, []byte(`{"jsonrpc":"2.0","id":1,"method":"server/discover"}`), "1", true)
		if err != nil {
			return err
		}
		if err = statelessCapabilitySupported(discovery, capability, missing); err != nil {
			return err
		}
		return use(ctx, &m)
	}
	payload := `{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":` + strconv.Quote(m.protocol) +
		`,"capabilities":{},"clientInfo":{"name":"Happy","version":"1"}}}`
	hello, sid, e := m.read(ctx, []byte(payload), "1", false)
	if e != nil {
		return e
	}
	if e = standardCapabilitySupported(hello, m.protocol, capability, missing); e != nil {
		return e
	}
	m.session = sid
	defer m.end(ctx)
	if e = m.ready(ctx); e != nil {
		return e
	}
	return use(ctx, &m)
}

// Metadata may span multiple pages, but cursors are scoped to this one
// owner-reviewed exchange and never leave it. Tool dispatch retains its
// separate complete-definition check and never uses this projected catalog.
func (p *ProtectedCatalog) listStandardTools(ctx context.Context) ([]string, bool, error) {
	const maxPages = 4
	const maxCursorBytes = 1024
	names := make([]string, 0, maxItems)
	limited := false
	err := p.withStandardTools(ctx, func(ctx context.Context, m *standardMCPExchange, list json.RawMessage) error {
		seenNames := make(map[string]bool, maxItems)
		seenCursors := make(map[string]bool, maxPages)
		remaining := maxItems
		for page := 1; ; page++ {
			rows, cursor, e := standardToolsPage(list)
			if e != nil || len(cursor) > maxCursorBytes ||
				(cursor != "" && (strings.Contains(cursor, m.token) || (m.session != "" && strings.Contains(cursor, m.session)))) {
				return errReply
			}
			batch := min(remaining, len(rows))
			var filtered bool
			names, filtered = appendStandardToolNames(names, rows[:batch], seenNames, m.token, m.session)
			limited = limited || filtered || len(rows) > batch
			remaining -= batch
			if cursor == "" {
				return nil
			}
			if page == maxPages || remaining == 0 || seenCursors[cursor] {
				limited = true
				return nil
			}
			seenCursors[cursor] = true
			id := page + 2
			request, e := json.Marshal(map[string]any{
				"jsonrpc": "2.0", "id": id, "method": "tools/list",
				"params": map[string]string{"cursor": cursor},
			})
			if e != nil {
				return errReply
			}
			list, _, e = m.read(ctx, request, strconv.Itoa(id), true)
			if e != nil {
				return e
			}
		}
	})
	if err != nil {
		return nil, false, err
	}
	return names, limited, nil
}

func (p *ProtectedCatalog) callStandardTool(ctx context.Context, name string) (text string, err error) {
	err = p.withStandardTools(ctx, func(ctx context.Context, m *standardMCPExchange, list json.RawMessage) error {
		if ctx.Err() != nil || (m.session != "" && strings.Contains(name, m.session)) || !reviewedToolEligible(list, name, true) {
			return errLocalToolDefinition
		}
		request, e := json.Marshal(map[string]any{
			"jsonrpc": "2.0", "id": 3, "method": "tools/call",
			"params": map[string]any{"name": name, "arguments": map[string]any{}},
		})
		if e != nil {
			return errLocalToolDefinition
		}
		result, _, e := m.read(ctx, request, "3", true)
		if e != nil {
			return errLocalToolResult
		}
		value, e := reviewedToolText(result, true)
		if e != nil || strings.Contains(value, m.token) || (m.session != "" && strings.Contains(value, m.session)) {
			return errLocalToolResult
		}
		text = value
		return nil
	})
	return text, err
}
