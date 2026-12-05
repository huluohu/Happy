package core

import (
	"bytes"
	"encoding/json"
	"strings"
)

// WebDAVPolicy references only a separately approved, privately owned resource.
// It never names a host path or grants authority to initialize/adopt a directory.
// Service activation additionally requires the private resource receipt and
// Basic-only business authentication; this DTO alone cannot open a resource.
type WebDAVPolicy struct {
	Version               string `json:"version"`
	ResourceID            string `json:"resourceID"`
	MaxRequestBytes       int64  `json:"maxRequestBytes"`
	RequestTimeoutSeconds int    `json:"requestTimeoutSeconds"`
}

func (p *WebDAVPolicy) UnmarshalJSON(raw []byte) error {
	type plain WebDAVPolicy
	var next plain
	fields := map[string]json.RawMessage{}
	allowed := map[string]bool{"version": true, "resourceID": true, "maxRequestBytes": true, "requestTimeoutSeconds": true}
	if strictObject(raw, allowed, &next) != nil || json.Unmarshal(raw, &fields) != nil {
		return fail("webdav_policy_invalid")
	}
	for key := range allowed {
		v, ok := fields[key]
		if !ok || bytes.Equal(bytes.TrimSpace(v), []byte("null")) {
			return fail("webdav_policy_invalid")
		}
	}
	q := WebDAVPolicy(next)
	if validateWebDAVPolicy(&q) != nil {
		return fail("webdav_policy_invalid")
	}
	*p = q
	return nil
}
func validateWebDAVPolicy(p *WebDAVPolicy) error {
	if p == nil || p.Version != "private-dav-v1" || len(p.ResourceID) != 36 || !strings.HasPrefix(p.ResourceID, "dav-") || p.MaxRequestBytes < 1 || p.MaxRequestBytes > 1<<30 || p.RequestTimeoutSeconds < 1 || p.RequestTimeoutSeconds > 3600 {
		return fail("webdav_policy_invalid")
	}
	for _, c := range p.ResourceID[4:] {
		if !(c >= '0' && c <= '9' || c >= 'a' && c <= 'f') {
			return fail("webdav_policy_invalid")
		}
	}
	return nil
}

func validateWebDAVSpec(s Spec) error {
	if s.Kind != "webdav" || validateWebDAVPolicy(s.WebDAV) != nil || s.FrontendProtocol != "https" || s.HTTPAuth == nil || s.HTTPAuth.Mode != "basic" || len(s.HTTPAuth.ExcludedPaths) != 0 || s.HTTPHost == "" || s.HTTPPathPrefix == "" || s.HTTPPathPrefix == "/" || s.HTTPStripPrefix || s.HTTPPlaintext != nil || len(s.HTTPResponseHeaders) != 0 {
		return fail("webdav_policy_invalid")
	}
	// Reuse the existing frontend/source/path/management-safe no-upstream
	// constant-response validation, without creating a proxy or backend target.
	candidate := copySpec(s)
	candidate.Kind = "http"
	candidate.WebDAV = nil
	candidate.HTTPAction = "text"
	candidate.HTTPText = &HTTPTextResponse{Version: "constant-v1", Status: 200}
	if s.HTTPAction != "" || s.HTTPText != nil {
		return fail("webdav_policy_invalid")
	}
	return validate(candidate)
}
func (s *Spec) validateWebDAVJSON(raw []byte) error {
	var fields map[string]json.RawMessage
	if json.Unmarshal(raw, &fields) != nil {
		return fail("webdav_policy_invalid")
	}
	return s.validateWebDAVJSONFields(fields)
}

func (s *Spec) validateWebDAVJSONFields(fields map[string]json.RawMessage) error {
	v, present := fields["webdav"]
	if present && bytes.Equal(bytes.TrimSpace(v), []byte("null")) || s.Kind == "webdav" && !present {
		return fail("webdav_policy_invalid")
	}
	if s.Kind == "webdav" || s.WebDAV != nil {
		return validateWebDAVSpec(*s)
	}
	return nil
}
