package core

import (
	"bytes"
	"encoding/json"
	"unicode/utf8"
)

const httpTextFeatureSchema = 20
const httpTextBodyMaxBytes = 8192

// HTTPTextResponse is an exact constant representation, never a template.
// It is intentionally separate from the body-free HTTPTextSummary projection.
type HTTPTextResponse struct {
	Version string `json:"version"`
	Status  int    `json:"status"`
	Body    string `json:"body"`
}

func isHTTPText(s Spec) bool { return serviceKind(s) == "http" && httpAction(s) == "text" }

func (p *HTTPTextResponse) UnmarshalJSON(raw []byte) error {
	keys := []string{"version", "status", "body"}
	if _, e := wolExactObject(raw, keys, keys); e != nil {
		return fail("http_text_policy_invalid")
	}
	type plain HTTPTextResponse
	var value plain
	if e := json.Unmarshal(raw, &value); e != nil {
		return fail("http_text_policy_invalid")
	}
	policy := HTTPTextResponse(value)
	if e := validateHTTPText(Spec{Kind: "http", HTTPAction: "text", HTTPText: &policy}); e != nil {
		return e
	}
	*p = policy
	return nil
}

// strictObject has already enforced the outer field boundary. Check presence
// separately because encoding/json skips pointer UnmarshalJSON for explicit null.
func (s *Spec) validateHTTPTextJSON(raw []byte) error {
	var fields map[string]json.RawMessage
	if e := json.Unmarshal(raw, &fields); e != nil {
		return fail("http_text_policy_invalid")
	}
	return s.validateHTTPTextJSONFields(fields)
}

func (s *Spec) validateHTTPTextJSONFields(fields map[string]json.RawMessage) error {
	value, present := fields["httpText"]
	if present && bytes.Equal(bytes.TrimSpace(value), []byte("null")) || isHTTPText(*s) && !present {
		return fail("http_text_policy_invalid")
	}
	return validateHTTPText(*s)
}

func validateHTTPText(s Spec) error {
	p := s.HTTPText
	if !isHTTPText(s) {
		if p != nil || s.HTTPAction == "text" {
			return fail("http_text_policy_invalid")
		}
		return nil
	}
	if p == nil || p.Version != "constant-v1" || len(p.Body) > httpTextBodyMaxBytes || !utf8.ValidString(p.Body) {
		return fail("http_text_policy_invalid")
	}
	switch p.Status {
	case 200, 400, 403, 404, 410, 429, 500, 502, 503, 504:
	default:
		return fail("http_text_policy_invalid")
	}
	for _, r := range p.Body {
		if r < 0x20 && r != '\t' && r != '\n' || r >= 0x7f && r <= 0x9f || r == 0x061c || r >= 0x200e && r <= 0x200f || r >= 0x202a && r <= 0x202e || r >= 0x2066 && r <= 0x2069 {
			return fail("http_text_policy_invalid")
		}
	}
	if s.Target != "" || s.BackendDNS != nil || s.BackendPool != nil || s.HTTPTransfer != nil || s.HTTPCORS != nil || s.UpstreamScheme != "" || s.TLSRootPEM != "" || s.TLSServerName != "" || s.HTTPStripPrefix || s.HTTPPreserveHost || forwardingMode(s) != "strip" || s.WebSocket || s.WebSocketMaxSeconds != 0 || s.HTTPRedirectURL != "" || s.HTTPRedirectStatus != 0 || s.HTTPRedirectQuery != "" || s.StaticPolicy != nil || s.Site != "" || s.SiteDigest != "" {
		return fail("http_text_policy_invalid")
	}
	return nil
}
func copyHTTPText(p *HTTPTextResponse) *HTTPTextResponse {
	if p == nil {
		return nil
	}
	out := *p
	return &out
}
func httpTextEqual(a, b *HTTPTextResponse) bool {
	if a == nil || b == nil {
		return a == b
	}
	return *a == *b
}
func stateHasHTTPText(s diskState) bool {
	for _, services := range stateFeatureServices(s) {
		for _, service := range services {
			if isHTTPText(service) || service.HTTPText != nil {
				return true
			}
		}
	}
	return false
}
