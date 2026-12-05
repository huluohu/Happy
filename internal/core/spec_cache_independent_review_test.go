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

// Literal pre-cache decode body from parent 5c584d6, kept only as an independent
// differential oracle. It does not share the new cached metadata.
func independentPreCacheSpecDecode(s *Spec, raw []byte) error {
	if e := s.validateGRPCJSON(raw); e != nil {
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
	// Reflect public tags, keeping all existing Spec fields while enforcing exact spelling.
	fields := map[string]bool{}
	t := reflect.TypeOf(plain{})
	for i := 0; i < t.NumField(); i++ {
		fields[strings.Split(t.Field(i).Tag.Get("json"), ",")[0]] = true
	}
	if e := strictObject(raw, fields, (*plain)(destination)); e != nil {
		return e
	}
	if e := destination.validateWebDAVJSON(raw); e != nil {
		return e
	}
	if e := destination.validateTCPPolicyJSON(raw); e != nil {
		return e
	}
	if e := destination.validateHTTPTextJSON(raw); e != nil {
		return e
	}
	if e := destination.validateWOLJSON(raw); e != nil {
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

func TestIndependentSpecCacheMatchesPreCacheDecoder(t *testing.T) {
	corpus := []string{`null`, `[]`, `{}`, `{"name":"changed"}`, `{"kind":"grpc","grpc":null}`, `{"kind":"webdav","webdav":null}`, `{"kind":"tcp","enabled":null}`, `{"kind":"tcp","future":1}`, `{"name":"a","name":"b"}`}
	typ := reflect.TypeOf(Spec{})
	for i := 0; i < typ.NumField(); i++ {
		tag := strings.Split(typ.Field(i).Tag.Get("json"), ",")[0]
		for _, value := range []string{`null`, `false`, `1.5`, `"x"`, `[]`, `{}`} {
			corpus = append(corpus, fmt.Sprintf(`{"%s":%s}`, tag, value))
		}
		corpus = append(corpus, fmt.Sprintf(`{"%s":null}`, strings.ToUpper(tag)))
	}
	dav := Spec{Kind: "webdav", Name: "private-dav", Listen: "127.0.0.1:18080", HTTPHost: "business.test:18080", HTTPPathPrefix: "/dav", FrontendProtocol: "https", HTTPAuth: &BusinessAuthPolicy{Version: "rebuild-v1", Mode: "basic"}, WebDAV: &WebDAVPolicy{Version: "private-dav-v1", ResourceID: "dav-" + strings.Repeat("a", 32), MaxRequestBytes: 1 << 20, RequestTimeoutSeconds: 30}}
	for _, s := range []Spec{validGRPCSpec(), dav} {
		raw, _ := json.Marshal(s)
		corpus = append(corpus, string(raw), string(raw[:len(raw)-1])+`,"future":1}`, string(raw[:len(raw)-1])+`,"name":"duplicate"}`)
	}
	for i, raw := range corpus {
		before := Spec{Name: "sentinel", Kind: "tcp", TCPMaxConnections: 3, TCPIdleSeconds: 30}
		a, b := copySpec(before), copySpec(before)
		ea := independentPreCacheSpecDecode(&a, []byte(raw))
		eb := b.UnmarshalJSON([]byte(raw))
		if fmt.Sprint(ea) != fmt.Sprint(eb) || !reflect.DeepEqual(a, b) {
			t.Fatalf("case%d changed: %s old=%v new=%v", i, raw, ea, eb)
		}
	}
	t.Logf("compared %d complete receiver/error cases", len(corpus))
}
func TestIndependentSpecCacheSchemaNeverAbsorbsInput(t *testing.T) {
	before := map[string]bool{}
	for k, v := range specJSONFields {
		before[k] = v
	}
	expected := map[string]bool{}
	typ := reflect.TypeOf(Spec{})
	for i := 0; i < typ.NumField(); i++ {
		expected[strings.Split(typ.Field(i).Tag.Get("json"), ",")[0]] = true
	}
	if !reflect.DeepEqual(before, expected) {
		t.Fatal("cache not exact schema tags")
	}
	var workers sync.WaitGroup
	for i := 0; i < 16; i++ {
		workers.Add(1)
		go func(i int) {
			defer workers.Done()
			for j := 0; j < 16; j++ {
				var s Spec
				_ = json.Unmarshal([]byte(fmt.Sprintf(`{"kind":"tcp","name":"private-%d-%d","unknown-%d":true}`, i, j, i)), &s)
				_ = json.Unmarshal([]byte(`{"name":"valid-local","enabled":false}`), &s)
			}
		}(i)
	}
	workers.Wait()
	if !reflect.DeepEqual(specJSONFields, before) {
		t.Fatal("input contaminated schema cache")
	}
}

type independentOldSpec Spec

func (s *independentOldSpec) UnmarshalJSON(raw []byte) error {
	return independentPreCacheSpecDecode((*Spec)(s), raw)
}
func BenchmarkIndependentSpecMetadataCache(b *testing.B) {
	raw := []byte(`{"name":"schema-fixture","listen":"127.0.0.1:24431","target":"127.0.0.1:24432","enabled":false}`)
	b.Run("old_exact_decoder", func(b *testing.B) {
		b.ReportAllocs()
		for i := 0; i < b.N; i++ {
			var s independentOldSpec
			if e := json.Unmarshal(raw, &s); e != nil {
				b.Fatal(e)
			}
		}
	})
	b.Run("cached_exact_decoder", func(b *testing.B) {
		b.ReportAllocs()
		for i := 0; i < b.N; i++ {
			var s Spec
			if e := json.Unmarshal(raw, &s); e != nil {
				b.Fatal(e)
			}
		}
	})
}
