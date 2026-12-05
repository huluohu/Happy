// Package mcpcatalog reads one deliberately designated local public-safe catalog page.
package mcpcatalog

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"mime"
	"net"
	"net/http"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"
)

const (
	version  = "2026-07-28"
	maxReply = 32 << 10
	maxItems = 32
)

var (
	ErrEndpoint     = errors.New("mcp_catalog_invalid_loopback_port")
	errUnavailable  = errors.New("mcp_catalog_endpoint_unavailable")
	errReply        = errors.New("mcp_catalog_invalid_or_unsupported_response")
	errVersion      = errors.New("mcp_catalog_unsupported_version")
	errResources    = errors.New("mcp_catalog_resources_not_advertised")
	namePunctuation = " _.-()"
	mimeToken       = regexp.MustCompile(`^[a-zA-Z0-9!#$&^_.+-]+/[a-zA-Z0-9!#$&^_.+-]+$`)
)

type Entry struct {
	Name string
	MIME string `json:"mimeType"`
}

func display(entry Entry) (Entry, bool) {
	if entry.Name == "" || len(entry.Name) > 96 || strings.TrimSpace(entry.Name) != entry.Name || !utf8.ValidString(entry.Name) {
		return Entry{}, false
	}
	for _, r := range entry.Name {
		if !unicode.IsLetter(r) && !unicode.IsNumber(r) && !strings.ContainsRune(namePunctuation, r) {
			return Entry{}, false
		}
	}
	if entry.MIME != "" && (len(entry.MIME) > 80 || !mimeToken.MatchString(entry.MIME)) {
		entry.MIME = ""
	}
	return entry, true
}

type catalogRequest func(context.Context, int, string, any) error

func openCatalog(port string) (catalogRequest, func(), error) {
	value, err := strconv.Atoi(port)
	if err != nil || value < 1024 || value > 65535 || strconv.Itoa(value) != port {
		return nil, nil, ErrEndpoint
	}
	target := "127.0.0.1:" + port
	dialer := &net.Dialer{}
	tr := &http.Transport{
		DialContext: func(ctx context.Context, _, address string) (net.Conn, error) {
			if address != target {
				return nil, ErrEndpoint
			}
			return dialer.DialContext(ctx, "tcp4", target)
		},
		DisableKeepAlives:      true,
		DisableCompression:     true,
		MaxResponseHeaderBytes: 8 << 10,
	}
	client := &http.Client{
		Transport:     tr,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	return catalogWire("http://"+target+"/mcp", client, ""), tr.CloseIdleConnections, nil
}

func catalogWire(endpoint string, client *http.Client, bearer string) catalogRequest {
	return func(ctx context.Context, id int, opaque string, out any) error {
		var method string
		params := map[string]any{"_meta": map[string]any{
			"io.modelcontextprotocol/protocolVersion":    version,
			"io.modelcontextprotocol/clientInfo":         map[string]string{"name": "Happy Local Catalog", "version": "0.1.0"},
			"io.modelcontextprotocol/clientCapabilities": map[string]any{},
		}}
		switch id {
		case 1, verifiedToolDiscoveryID:
			method = "server/discover"
		case 2:
			method = "resources/list"
		case 3:
			if !opaqueResource.MatchString(opaque) {
				return errReply
			}
			method = "resources/read"
			params["uri"] = opaque
		case toolNamesRequestID, verifiedToolNamesID:
			method = "tools/list"
		case localToolCallID:
			if !toolName.MatchString(opaque) {
				return errReply
			}
			method = "tools/call"
			params["name"] = opaque
			params["arguments"] = map[string]any{}
		case resourceTemplateNamesRequestID:
			method = "resources/templates/list"
		default:
			return errReply
		}
		body, err := json.Marshal(map[string]any{"jsonrpc": "2.0", "id": id, "method": method, "params": params})
		if err != nil {
			return errReply
		}
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(body))
		if err != nil {
			return errUnavailable
		}
		if bearer != "" {
			req.Header.Set("Authorization", "Bearer "+bearer)
		}
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Accept", "application/json, text/event-stream")
		req.Header.Set("MCP-Protocol-Version", version)
		req.Header.Set("Mcp-Method", method)
		verified := id == verifiedToolDiscoveryID || id == verifiedToolNamesID || id == localToolCallID
		if id == resourceTemplateNamesRequestID || verified {
			req.Header.Set("Cache-Control", "no-store")
		}
		if id == 3 || id == localToolCallID {
			req.Header.Set("Mcp-Name", opaque)
		}
		resp, err := client.Do(req)
		if err != nil {
			return errUnavailable
		}
		defer resp.Body.Close()
		if verified {
			replyVersions := resp.Header.Values("MCP-Protocol-Version")
			if len(resp.Header.Values("Mcp-Session-Id")) != 0 ||
				(len(replyVersions) != 0 && (len(replyVersions) != 1 || replyVersions[0] != version)) {
				return errVersion
			}
		}
		content, _, err := mime.ParseMediaType(resp.Header.Get("Content-Type"))
		if resp.StatusCode != http.StatusOK || err != nil || resp.Header.Get("Content-Encoding") != "" {
			return errUnavailable
		}
		var reply rpcReply
		decode := decodeCatalogRPC
		if id == resourceTemplateNamesRequestID || verified {
			decode = decodeTemplateRPC
		}
		switch content {
		case "application/json":
			raw, err := io.ReadAll(io.LimitReader(resp.Body, maxReply+1))
			if err != nil || len(raw) > maxReply {
				return errReply
			}
			reply, err = decode(raw)
			if err != nil {
				return err
			}
		case "text/event-stream":
			if id == resourceTemplateNamesRequestID || verified {
				reply, err = readEventReplyWith(resp.Body, decode)
			} else {
				reply, err = readEventReply(resp.Body)
			}
			if err != nil {
				return err
			}
		default:
			return errUnavailable
		}
		if reply.JSONRPC != "2.0" || string(reply.ID) != strconv.Itoa(id) || reply.Method != "" || reply.Error != nil || len(reply.Result) == 0 || reply.Result[0] != '{' || json.Unmarshal(reply.Result, out) != nil {
			return errReply
		}
		return nil
	}
}

type catalogItem struct {
	Entry
	URI string `json:"uri"`
}

func listCatalog(ctx context.Context, call catalogRequest) ([]catalogItem, bool, error) {
	ctx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()

	var discover struct {
		ResultType   string                     `json:"resultType"`
		Versions     []string                   `json:"supportedVersions"`
		Capabilities map[string]json.RawMessage `json:"capabilities"`
	}
	if err := call(ctx, 1, "", &discover); err != nil {
		return nil, false, err
	}
	if discover.ResultType != "complete" || !slices.Contains(discover.Versions, version) {
		return nil, false, errVersion
	}
	resources := discover.Capabilities["resources"]
	if len(resources) == 0 || resources[0] != '{' {
		return nil, false, errResources
	}

	var list struct {
		ResultType string        `json:"resultType"`
		Resources  []catalogItem `json:"resources"`
		NextCursor string        `json:"nextCursor"`
	}
	if err := call(ctx, 2, "", &list); err != nil {
		return nil, false, err
	}
	if list.ResultType != "complete" || list.Resources == nil {
		return nil, false, errReply
	}
	return list.Resources, len(list.Resources) > maxItems || list.NextCursor != "", nil
}

func Read(ctx context.Context, port string) ([]Entry, bool, error) {
	call, close, err := openCatalog(port)
	if err != nil {
		return nil, false, err
	}
	defer close()
	items, limited, err := listCatalog(ctx, call)
	if err != nil {
		return nil, false, err
	}
	var result []Entry
	for _, item := range items[:min(len(items), maxItems)] {
		if row, ok := display(item.Entry); ok {
			result = append(result, row)
		} else {
			limited = true
		}
	}
	return result, limited, nil
}
