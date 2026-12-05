package core

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"net/url"
	"reflect"
	"strings"
)

type BusinessAuthPolicy struct {
	Version       string   `json:"version"`
	Mode          string   `json:"mode"`
	ExcludedPaths []string `json:"excludedPaths,omitempty"`
}

// strictObject rejects duplicate, case-aliased and unknown fields before normal decoding.
func strictObject(raw []byte, fields map[string]bool, out any) error {
	d := json.NewDecoder(bytes.NewReader(raw))
	tok, e := d.Token()
	if e != nil || tok != json.Delim('{') {
		return fail("invalid_policy")
	}
	seen := map[string]bool{}
	for d.More() {
		tok, e = d.Token()
		if e != nil {
			return fail("invalid_policy")
		}
		k, ok := tok.(string)
		if !ok || seen[k] || !fields[k] {
			return fail("invalid_policy")
		}
		seen[k] = true
		var v json.RawMessage
		if d.Decode(&v) != nil {
			return fail("invalid_policy")
		}
	}
	if tok, e = d.Token(); e != nil || tok != json.Delim('}') {
		return fail("invalid_policy")
	}
	var tail any
	if d.Decode(&tail) != io.EOF {
		return fail("invalid_policy")
	}
	return json.Unmarshal(raw, out)
}
func (p *BusinessAuthPolicy) UnmarshalJSON(raw []byte) error {
	type plain BusinessAuthPolicy
	return strictObject(raw, map[string]bool{"version": true, "mode": true, "excludedPaths": true}, (*plain)(p))
}
func reservedAuthPath(p string) bool {
	for _, v := range strings.Split(p, "/") {
		if v == ".happy-auth" {
			return true
		}
	}
	return false
}
func validateBusinessAuthPolicy(s Spec) error {
	p := s.HTTPAuth
	if p == nil {
		return nil
	}
	if !isHTTPService(s) || httpAction(s) == "redirect" || p.Version != "rebuild-v1" || (p.Mode != "basic" && p.Mode != "session") || len(p.ExcludedPaths) > 16 {
		return fail("business_auth_policy_invalid")
	}
	seen := map[string]bool{}
	for _, v := range p.ExcludedPaths {
		if v == "/" || !strings.HasPrefix(v, "/") || strings.HasSuffix(v, "/") || strings.ContainsAny(v, "%\\?#:\x00") || strings.Contains(v, "//") || reservedAuthPath(v) || seen[v] {
			return fail("business_auth_policy_invalid")
		}
		for _, seg := range strings.Split(v, "/") {
			if seg == "." || seg == ".." {
				return fail("business_auth_policy_invalid")
			}
		}
		seen[v] = true
	}
	return nil
}

// specJSONFields is immutable schema metadata, derived once from the same
// public tags used before this cache. strictObject only reads this private map;
// every input still traverses the full unknown/duplicate/type/union checks.
// Never put request data, parse results or authorization decisions in this map.
var specJSONFields = func() map[string]bool {
	fields := map[string]bool{}
	t := reflect.TypeOf(Spec{})
	for i := 0; i < t.NumField(); i++ {
		fields[strings.Split(t.Field(i).Tag.Get("json"), ",")[0]] = true
	}
	return fields
}()

func (s *Spec) UnmarshalJSON(raw []byte) error {
	// Reuse this invocation's first raw-field view only for later presence/null
	// checks. It is not a uniqueness or type proof: strictObject still scans the
	// original bytes and decodes in full, and all feature validators still run.
	var fields map[string]json.RawMessage
	if json.Unmarshal(raw, &fields) != nil {
		return fail("grpc_policy_invalid")
	}
	if e := s.validateGRPCJSONFields(raw, fields); e != nil {
		return e
	}
	// Strict grpc and webdav specs are clean atomic replacements. Keep omission/merge
	// semantics for every other kind.
	var discriminator struct {
		Kind string `json:"kind"`
	}
	_ = json.Unmarshal(raw, &discriminator)
	var clean Spec
	destination := s
	if discriminator.Kind == "grpc" || discriminator.Kind == "webdav" || fields["cloudflareDNS"] != nil || s.CloudflareDNS != nil {
		destination = &clean
	}
	type plain Spec
	// Reuse only the immutable tag set; validate this input in full every time.
	if e := strictObject(raw, specJSONFields, (*plain)(destination)); e != nil {
		return e
	}
	if e := destination.validateWebDAVJSONFields(fields); e != nil {
		return e
	}
	if e := destination.validateTCPPolicyJSONFields(fields); e != nil {
		return e
	}
	if e := destination.validateHTTPTextJSONFields(fields); e != nil {
		return e
	}
	if e := destination.validateWOLJSONFields(raw, fields); e != nil {
		return e
	}
	if e := destination.validateCloudflareDNSJSON(fields); e != nil {
		return e
	}
	if destination != s {
		*s = clean
	}
	return nil
}

func (s *ConfigSnapshot) UnmarshalJSON(raw []byte) error {
	type plain ConfigSnapshot
	return strictObject(raw, map[string]bool{"version": true, "services": true}, (*plain)(s))
}

// The namespace is reserved before generic/redirect dispatch. Reject a second
// decode that could turn an apparently ordinary route into an auth endpoint.
func businessEndpointPath(r *http.Request) (reserved, ambiguous bool) {
	value := r.URL.Path
	if reservedAuthPath(value) {
		_, e := staticRequestPath(r)
		return true, e != nil
	}
	for i := 0; i < 2; i++ {
		next, e := url.PathUnescape(value)
		if e != nil || next == value {
			return false, false
		}
		if reservedAuthPath(next) {
			return true, true
		}
		value = next
	}
	return false, false
}
