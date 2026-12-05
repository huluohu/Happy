package core

import (
	"bytes"
	"encoding/json"
	"fmt"
	"reflect"
	"strings"
	"sync"
	"testing"
)

// Literal 4f5bcf5 decoder/validator bodies frozen before raw-view reuse.
// Only names are changed. Do not call the refactored production wrappers.

func rawViewOldSpecDecode(s *Spec, raw []byte) error {
	if e := rawViewOldGRPC(s, raw); e != nil {
		return e
	}
	// Strict gRPC, WebDAV and Cloudflare DDNS are atomic replacements.
	// Ordinary kinds retain omission/merge semantics.
	var discriminator struct {
		Kind string `json:"kind"`
	}
	_ = json.Unmarshal(raw, &discriminator)
	var cloudflareFields map[string]json.RawMessage
	if e := json.Unmarshal(raw, &cloudflareFields); e != nil {
		return e
	}
	var clean Spec
	destination := s
	if _, cfField := cloudflareFields["cloudflareDNS"]; discriminator.Kind == "grpc" || discriminator.Kind == "webdav" || cfField || s.CloudflareDNS != nil {
		destination = &clean
	}
	type plain Spec
	// Reuse only the immutable tag set; validate this input in full every time.
	if e := strictObject(raw, specJSONFields, (*plain)(destination)); e != nil {
		return e
	}
	if e := rawViewOldDAV(destination, raw); e != nil {
		return e
	}
	if e := rawViewOldTCP(destination, raw); e != nil {
		return e
	}
	if e := rawViewOldText(destination, raw); e != nil {
		return e
	}
	if e := rawViewOldWOL(destination, raw); e != nil {
		return e
	}
	// The later Cloudflare adapter requires exact, standalone DDNS specs.
	// Keep this oracle independent of the shared raw-field validator.
	if value, exists := cloudflareFields["cloudflareDNS"]; exists {
		if string(bytes.TrimSpace(value)) == "null" || destination.CloudflareDNS == nil {
			return fail("cloudflare_dns_invalid")
		}
		if e := validateCloudflareDNSSpec(*destination); e != nil {
			return e
		}
	}
	if destination != s {
		*s = clean
	}
	return nil
}

func rawViewOldGRPC(s *Spec, raw []byte) error {
	var fields map[string]json.RawMessage
	if json.Unmarshal(raw, &fields) != nil {
		return fail("grpc_policy_invalid")
	}
	for k := range fields {
		if strings.EqualFold(k, "grpc") && k != "grpc" {
			return fail("grpc_policy_invalid")
		}
	}
	var kind string
	_ = json.Unmarshal(fields["kind"], &kind)
	if kind != "grpc" {
		if _, ok := fields["grpc"]; ok {
			return fail("grpc_policy_invalid")
		}
		return nil
	}
	for k, value := range fields {
		if bytes.Equal(bytes.TrimSpace(value), []byte("null")) {
			return fail("grpc_policy_invalid")
		}
		if !grpcSpecFields[k] {
			return fail("grpc_policy_invalid")
		}
	}
	type plain Spec
	var next plain
	if strictObject(raw, grpcSpecFields, &next) != nil || validateGRPCSpec(Spec(next)) != nil {
		return fail("grpc_policy_invalid")
	}
	return nil
}

func rawViewOldDAV(s *Spec, raw []byte) error {
	var fields map[string]json.RawMessage
	if json.Unmarshal(raw, &fields) != nil {
		return fail("webdav_policy_invalid")
	}
	v, present := fields["webdav"]
	if present && bytes.Equal(bytes.TrimSpace(v), []byte("null")) || s.Kind == "webdav" && !present {
		return fail("webdav_policy_invalid")
	}
	if s.Kind == "webdav" || s.WebDAV != nil {
		return validateWebDAVSpec(*s)
	}
	return nil
}

func rawViewOldTCP(s *Spec, raw []byte) error {
	var fields map[string]json.RawMessage
	if json.Unmarshal(raw, &fields) != nil {
		return fail("tcp_policy_invalid")
	}
	for _, name := range []string{"tcpMaxConnections", "tcpIdleSeconds"} {
		if value, present := fields[name]; present && bytes.Equal(bytes.TrimSpace(value), []byte("null")) {
			return fail("tcp_policy_invalid")
		}
	}
	return validateTCPPolicy(*s)
}

func rawViewOldText(s *Spec, raw []byte) error {
	var fields map[string]json.RawMessage
	if e := json.Unmarshal(raw, &fields); e != nil {
		return fail("http_text_policy_invalid")
	}
	value, present := fields["httpText"]
	if present && bytes.Equal(bytes.TrimSpace(value), []byte("null")) || isHTTPText(*s) && !present {
		return fail("http_text_policy_invalid")
	}
	return validateHTTPText(*s)
}

func rawViewOldWOL(s *Spec, raw []byte) error {
	type plain Spec
	var probe map[string]json.RawMessage
	if e := json.Unmarshal(raw, &probe); e != nil {
		return e
	}
	isWOL := false
	var kind string
	json.Unmarshal(probe["kind"], &kind)
	isWOL = kind == "wol" || s.Kind == "wol" || s.WOL != nil
	for k := range probe {
		if strings.EqualFold(k, "wol") {
			isWOL = true
		}
	}
	if !isWOL {
		// strictObject already decoded the legacy receiver. Preserve its omitted
		// fields and explicit nulls instead of decoding again into a zero value.
		return nil
	}
	if isWOL {
		keys := []string{"kind", "name", "enabled", "listen", "target", "wol"}
		if _, e := wolExactObject(raw, keys, []string{"kind", "name", "enabled", "wol"}); e != nil {
			return e
		}
		if kind != "wol" {
			return fail("wol_invalid")
		}
	}
	var v plain
	if e := json.Unmarshal(raw, &v); e != nil {
		return e
	}
	*s = Spec(v)
	if isWOL {
		c, e := normalizeWOL(*s.WOL)
		if e != nil {
			return e
		}
		copy := *s
		copy.WOL = &c
		if e = validateWOL(copy); e != nil {
			return e
		}
	}
	return nil
}

func rawViewCorpus(t testing.TB) []string {
	t.Helper()
	corpus := []string{`null`, `[]`, `0`, `true`, `"text"`, `{}`, `{`, `{"kind":`, `{"name":"x"} {}`, `{"name":"x"} trailing`, `{"name":"x",}`, `{"name":"first","name":"second"}`, `{"unknown":true}`, `{"kind":"tcp","enabled":null}`, `{"kind":"tcp","httpAuth":{"version":"rebuild-v1","mode":"basic","Mode":"session"}}`}
	typ := reflect.TypeOf(Spec{})
	for i := 0; i < typ.NumField(); i++ {
		tag := strings.Split(typ.Field(i).Tag.Get("json"), ",")[0]
		for _, value := range []string{`null`, `false`, `0`, `1.5`, `"x"`, `[]`, `{}`} {
			corpus = append(corpus, fmt.Sprintf(`{"%s":%s}`, tag, value))
		}
		corpus = append(corpus, fmt.Sprintf(`{"%s":null}`, strings.ToUpper(tag)))
	}
	for _, key := range []string{"kind", "grpc", "webdav", "wol", "httpText", "tcpMaxConnections", "tcpIdleSeconds"} {
		for _, a := range []string{`null`, `"tcp"`, `"grpc"`, `"webdav"`, `"wol"`, `{}`, `1`} {
			for _, b := range []string{`null`, `"tcp"`, `"grpc"`, `{}`} {
				corpus = append(corpus, fmt.Sprintf(`{"%s":%s,"%s":%s}`, key, a, key, b), fmt.Sprintf(`{"%s":%s,"%s":%s}`, key, a, strings.ToUpper(key), b))
			}
		}
	}
	dav := Spec{Kind: "webdav", Name: "private-dav", Listen: "127.0.0.1:18080", HTTPHost: "business.test:18080", HTTPPathPrefix: "/dav", FrontendProtocol: "https", HTTPAuth: &BusinessAuthPolicy{Version: "rebuild-v1", Mode: "basic"}, WebDAV: &WebDAVPolicy{Version: "private-dav-v1", ResourceID: "dav-" + strings.Repeat("a", 32), MaxRequestBytes: 1 << 20, RequestTimeoutSeconds: 30}}
	for _, s := range []Spec{validGRPCSpec(), dav, textSpecFixture(), wolSpec()} {
		raw, e := json.Marshal(s)
		if e != nil {
			t.Fatal(e)
		}
		corpus = append(corpus, string(raw), string(raw[:len(raw)-1])+`,"future":1}`, string(raw[:len(raw)-1])+`,"name":"duplicate"}`)
		var doc map[string]json.RawMessage
		if e = json.Unmarshal(raw, &doc); e != nil {
			t.Fatal(e)
		}
		for _, key := range []string{"grpc", "webdav", "wol", "httpText", "httpAuth"} {
			if nested, ok := doc[key]; ok {
				for _, suffix := range []string{`,"future":true}`, `,"version":null}`, `,"version":"duplicate"}`} {
					changed := make(map[string]json.RawMessage, len(doc))
					for k, v := range doc {
						changed[k] = v
					}
					changed[key] = json.RawMessage(string(nested[:len(nested)-1]) + suffix)
					v, e := json.Marshal(changed)
					if e != nil {
						t.Fatal(e)
					}
					corpus = append(corpus, string(v))
				}
			}
		}
	}
	return corpus
}
func rawViewSeeds() []Spec {
	return []Spec{{}, {Name: "sentinel", Kind: "tcp", TCPMaxConnections: 3, TCPIdleSeconds: 30, HTTPResponseHeaders: []HTTPResponseHeader{}}, {Name: "legacy", Kind: "http", HTTPAuth: &BusinessAuthPolicy{Version: "rebuild-v1", Mode: "session", ExcludedPaths: []string{}}, HTTPResponseHeaders: []HTTPResponseHeader{{Name: "X-Fixture", Value: "retained"}}}, validGRPCSpec(), textSpecFixture(), wolSpec()}
}
func rawViewError(e error) string {
	if e == nil {
		return "<nil>"
	}
	return fmt.Sprintf("%T:%v", e, e)
}
func TestSpecRawViewDifferential(t *testing.T) {
	corpus := rawViewCorpus(t)
	for i, raw := range corpus {
		for j, old := range rawViewSeeds() {
			current := rawViewSeeds()[j]
			eo := rawViewOldSpecDecode(&old, []byte(raw))
			en := current.UnmarshalJSON([]byte(raw))
			if rawViewError(eo) != rawViewError(en) || !reflect.DeepEqual(old, current) {
				t.Fatalf("case%d seed%d input=%s\nold-error=%s new-error=%s\nold=%#v\nnew=%#v", i, j, raw, rawViewError(eo), rawViewError(en), old, current)
			}
		}
	}
	t.Logf("%d raw cases x %d receiver seeds = %d complete receiver+typed-error comparisons", len(corpus), len(rawViewSeeds()), len(corpus)*len(rawViewSeeds()))
}
func TestSpecRawViewConcurrentIsolation(t *testing.T) {
	corpus := rawViewCorpus(t)
	var wg sync.WaitGroup
	for worker := 0; worker < 16; worker++ {
		wg.Add(1)
		go func(worker int) {
			defer wg.Done()
			for n := 0; n < 24; n++ {
				raw := []byte(corpus[(worker*24+n)%len(corpus)])
				old := rawViewSeeds()[2]
				current := rawViewSeeds()[2]
				eo := rawViewOldSpecDecode(&old, raw)
				en := current.UnmarshalJSON(raw)
				if rawViewError(eo) != rawViewError(en) || !reflect.DeepEqual(old, current) {
					t.Errorf("concurrent case %d/%d changed", worker, n)
				}
			}
		}(worker)
	}
	wg.Wait()
}
func TestSpecRawViewAllocationBudget(t *testing.T) {
	var err error
	allocations := testing.AllocsPerRun(32, func() { var s Spec; err = json.Unmarshal(schemaCacheValidJSON, &s) })
	if err != nil {
		t.Fatal(err)
	}
	// Pinned Go1.27.4. Static-schema baseline ~108; allow margin over one raw view.
	// No wall-clock assertion and no claim about complete-state or suite speed.
	if allocations > 80 {
		t.Fatalf("redundant whole-Spec RawMessage scans: %.0f allocations, budget80", allocations)
	}
	t.Logf("one-input Spec decode allocations %.0f", allocations)
}

type rawViewBaselineSpec Spec

func (s *rawViewBaselineSpec) UnmarshalJSON(raw []byte) error {
	return rawViewOldSpecDecode((*Spec)(s), raw)
}
func BenchmarkSpecRawView(b *testing.B) {
	for _, old := range []bool{true, false} {
		name := "candidate"
		if old {
			name = "literal_baseline"
		}
		b.Run(name, func(b *testing.B) {
			b.ReportAllocs()
			for i := 0; i < b.N; i++ {
				var e error
				if old {
					var s rawViewBaselineSpec
					e = json.Unmarshal(schemaCacheValidJSON, &s)
				} else {
					var s Spec
					e = json.Unmarshal(schemaCacheValidJSON, &s)
				}
				if e != nil {
					b.Fatal(e)
				}
			}
		})
	}
}

func TestSpecRawViewCallableWrappersUnchanged(t *testing.T) {
	type validator func(*Spec, []byte) error
	pairs := []struct {
		name         string
		old, current validator
	}{
		{"grpc", rawViewOldGRPC, (*Spec).validateGRPCJSON},
		{"webdav", rawViewOldDAV, (*Spec).validateWebDAVJSON},
		{"tcp", rawViewOldTCP, (*Spec).validateTCPPolicyJSON},
		{"httpText", rawViewOldText, (*Spec).validateHTTPTextJSON},
		{"wol", rawViewOldWOL, (*Spec).validateWOLJSON},
	}
	for _, v := range pairs {
		for i, raw := range rawViewCorpus(t) {
			// These methods are separately callable on partially populated receivers.
			for j, old := range rawViewSeeds() {
				current := rawViewSeeds()[j]
				eo := v.old(&old, []byte(raw))
				en := v.current(&current, []byte(raw))
				if rawViewError(eo) != rawViewError(en) || !reflect.DeepEqual(old, current) {
					t.Fatalf("wrapper %s case%d seed%d changed", v.name, i, j)
				}
			}
		}
	}
}
