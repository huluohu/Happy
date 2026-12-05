package core

import (
	"io"
	"net/http"
	"net/textproto"
	"sort"
	"strings"
)

type HTTPResponseHeader struct {
	Name  string `json:"name"`
	Value string `json:"value"`
}

func canonicalResponseHeaders(rows []HTTPResponseHeader) []HTTPResponseHeader {
	if len(rows) == 0 {
		return nil
	}
	out := append([]HTTPResponseHeader(nil), rows...)
	for i := range out {
		out[i].Name = textproto.CanonicalMIMEHeaderKey(out[i].Name)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out
}
func responseHeadersEqual(a, b []HTTPResponseHeader) bool {
	a = canonicalResponseHeaders(a)
	b = canonicalResponseHeaders(b)
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}
func allowedResponseHeader(name string) bool {
	switch name {
	case "x-content-type-options", "x-frame-options", "referrer-policy":
		return true
	}
	if !strings.HasPrefix(name, "x-") {
		return false
	}
	for _, prefix := range []string{"x-happy", "x-forwarded", "x-original", "x-rewrite", "x-real-ip", "x-client-ip", "x-auth", "x-api-key", "x-csrf", "x-xsrf", "x-accel", "x-sendfile", "x-reproxy", "x-xss-protection", "x-cookie", "x-set-cookie", "x-content-length", "x-content-encoding", "x-host", "x-url", "x-redirect"} {
		if strings.HasPrefix(name, prefix) {
			return false
		}
	}
	parts := strings.Split(name[2:], "-")
	for _, part := range parts {
		if part == "" {
			return false
		}
		for _, r := range part {
			if !(r >= 'a' && r <= 'z' || r >= '0' && r <= '9') {
				return false
			}
		}
	}
	return true
}
func validateResponseHeaders(s Spec) error {
	rows := s.HTTPResponseHeaders
	if len(rows) == 0 {
		return nil
	}
	if serviceKind(s) != "http" || (httpAction(s) != "proxy" && !isHTTPText(s)) || len(rows) > 8 {
		return fail("invalid_response_header_policy")
	}
	seen := map[string]bool{}
	total := 0
	for _, row := range rows {
		for _, r := range row.Name {
			if r > 127 {
				return fail("invalid_response_header_policy")
			}
		}
		name := strings.ToLower(row.Name)
		if len(name) > 64 || !allowedResponseHeader(name) || seen[name] || len(row.Value) > 1024 || row.Value != strings.TrimSpace(row.Value) {
			return fail("invalid_response_header_policy")
		}
		seen[name] = true
		for _, r := range row.Value {
			if r < 32 || r > 126 {
				return fail("invalid_response_header_policy")
			}
		}
		total += len(row.Name) + len(row.Value) + 4
		if total > 4096 {
			return fail("invalid_response_header_policy")
		}
		switch name {
		case "x-content-type-options":
			if row.Value != "nosniff" {
				return fail("invalid_response_header_policy")
			}
		case "x-frame-options":
			if row.Value != "DENY" && row.Value != "SAMEORIGIN" {
				return fail("invalid_response_header_policy")
			}
		case "referrer-policy":
			switch row.Value {
			case "no-referrer", "same-origin", "strict-origin", "strict-origin-when-cross-origin":
			default:
				return fail("invalid_response_header_policy")
			}
		}
	}
	return nil
}
func applyResponseHeaders(r *http.Response, rows []HTTPResponseHeader, cors bool) {
	if r.StatusCode == http.StatusSwitchingProtocols {
		return
	}
	for _, row := range rows {
		r.Header.Set(row.Name, row.Value)
	}
	filterResponseTrailers(r, rows, cors)
	if r.Body != nil {
		r.Body = &responseTrailerBody{ReadCloser: r.Body, response: r, rows: rows, cors: cors}
	}
}
func filterManagementResponseCookies(header http.Header) {
	cookies := header.Values("Set-Cookie")
	header.Del("Set-Cookie")
	for _, v := range cookies {
		if !managementCookie(strings.TrimSpace(strings.SplitN(v, "=", 2)[0])) {
			header.Add("Set-Cookie", v)
		}
	}
}
func filterResponseTrailers(r *http.Response, rows []HTTPResponseHeader, cors bool) {
	if cors {
		stripCORS(r.Trailer)
	}
	for _, row := range rows {
		r.Trailer.Del(row.Name)
	}
	filterManagementResponseCookies(r.Trailer)
}

type responseTrailerBody struct {
	io.ReadCloser
	response *http.Response
	rows     []HTTPResponseHeader
	cors     bool
}

func (b *responseTrailerBody) Read(p []byte) (int, error) {
	n, e := b.ReadCloser.Read(p)
	if e != nil {
		filterResponseTrailers(b.response, b.rows, b.cors)
	}
	return n, e
}
func (b *responseTrailerBody) Close() error {
	e := b.ReadCloser.Close()
	filterResponseTrailers(b.response, b.rows, b.cors)
	return e
}
