package core

import (
	"bytes"
	"encoding/json"
	"reflect"
	"sync"
	"testing"
)

// Independent additions to the literal-oracle matrix. Preserve reachable old
// nested aliases as well as the receiver, and exercise encoding/json entry too.
func TestIndependentSpecRawViewAliasFailureAndEntryOrder(t *testing.T) {
	cases := [][]byte{
		[]byte(`{"name":"changed","httpResponseHeaders":[],"httpText":null}`),
		[]byte(`{"kind":"grpc","GRPC":null,"webdav":null}`),
		[]byte(`{"kind":"webdav","webdav":null,"tcpMaxConnections":null,"httpText":null,"wol":null}`),
		[]byte(`{"kind":"tcp","tcpMaxConnections":null,"httpText":null}`),
		[]byte(`{"kind":8,"httpText":null}`),
		[]byte(`{"kind":"grpc","\u0067rpc":null,"grpc":{}}`),
		[]byte(`{"name":"a","\u006eame":"b"}`),
		[]byte(`{"name":"changed","httpAuth":{"version":"rebuild-v1","mode":"session","excludedPaths":[]},"httpText":null}`),
		[]byte(`{"name":"x","httpResponseHeaders":null}`),
		[]byte(`{"kind":"wol","name":"changed","enabled":true,"wol":null}`),
		[]byte("{\"name\":\"bad\xfftext\"}"), []byte(`null`), []byte(`[]`), []byte(`{"kind":`),
	}
	for i, raw := range cases {
		for j := range rawViewSeeds() {
			for _, entry := range []bool{false, true} {
				old, current := rawViewSeeds()[j], rawViewSeeds()[j]
				oldAuth, newAuth := old.HTTPAuth, current.HTTPAuth
				oldWOL, newWOL := old.WOL, current.WOL
				oldGRPC, newGRPC := old.GRPC, current.GRPC
				oldText, newText := old.HTTPText, current.HTTPText
				var eo, en error
				before := append([]byte(nil), raw...)
				if entry {
					eo = json.Unmarshal(raw, (*rawViewBaselineSpec)(&old))
					en = json.Unmarshal(raw, &current)
				} else {
					eo = rawViewOldSpecDecode(&old, raw)
					en = current.UnmarshalJSON(raw)
				}
				if rawViewError(eo) != rawViewError(en) || !reflect.DeepEqual(old, current) || !bytes.Equal(before, raw) {
					t.Fatalf("entry=%v case%d seed%d changed receiver/error/input", entry, i, j)
				}
				if (old.HTTPAuth == oldAuth) != (current.HTTPAuth == newAuth) || (old.WOL == oldWOL) != (current.WOL == newWOL) || (old.GRPC == oldGRPC) != (current.GRPC == newGRPC) || (old.HTTPText == oldText) != (current.HTTPText == newText) {
					t.Fatalf("case%d seed%d changed nested alias identity", i, j)
				}
				if !reflect.DeepEqual(oldAuth, newAuth) || !reflect.DeepEqual(oldWOL, newWOL) || !reflect.DeepEqual(oldGRPC, newGRPC) || !reflect.DeepEqual(oldText, newText) {
					t.Fatalf("case%d seed%d changed externally reachable old nested value", i, j)
				}
			}
		}
	}
	// Legacy failure is intentionally not atomic, and nonnil-empty stays visible.
	old, current := rawViewSeeds()[2], rawViewSeeds()[2]
	raw := []byte(`{"name":"changed","httpResponseHeaders":[],"httpText":null}`)
	eo, en := rawViewOldSpecDecode(&old, raw), current.UnmarshalJSON(raw)
	if eo == nil || en == nil || current.Name != "changed" || current.HTTPResponseHeaders == nil || len(current.HTTPResponseHeaders) != 0 || !reflect.DeepEqual(old, current) {
		t.Fatal("legacy partial-error or nonnil-empty contract changed")
	}
	// Strict kinds must not mutate the old receiver or its retained alias on fail.
	for _, raw := range [][]byte{cases[1], cases[2]} {
		current := rawViewSeeds()[2]
		before := rawViewSeeds()[2]
		alias := current.HTTPAuth
		if current.UnmarshalJSON(raw) == nil || !reflect.DeepEqual(current, before) || current.HTTPAuth != alias {
			t.Fatal("strict kind failure mutated old receiver")
		}
	}
}

func TestIndependentSpecRawViewReuseAndReadOnlyHelpers(t *testing.T) {
	var first Spec
	raw, err := json.Marshal(textSpecFixture())
	if err != nil {
		t.Fatal(err)
	}
	if err = first.UnmarshalJSON(raw); err != nil {
		t.Fatal(err)
	}
	saved := textSpecFixture()
	// Caller owns this buffer and may overwrite it after UnmarshalJSON returns.
	for i := range raw {
		raw[i] = ' '
	}
	if !reflect.DeepEqual(first, saved) {
		t.Fatal("post-return caller buffer reuse corrupted decoded receiver")
	}
	corpus := [][]byte{schemaCacheValidJSON}
	for _, spec := range []Spec{validGRPCSpec(), textSpecFixture(), wolSpec()} {
		raw, err := json.Marshal(spec)
		if err != nil {
			t.Fatal(err)
		}
		corpus = append(corpus, raw)
	}
	for i, raw := range corpus {
		var fields map[string]json.RawMessage
		if err := json.Unmarshal(raw, &fields); err != nil {
			t.Fatal(err)
		}
		before := map[string]json.RawMessage{}
		for key, value := range fields {
			before[key] = append(json.RawMessage(nil), value...)
		}
		snapshot := append([]byte(nil), raw...)
		var workers sync.WaitGroup
		for n := 0; n < 8; n++ {
			workers.Add(1)
			go func() {
				defer workers.Done()
				s := Spec{}
				_ = s.validateGRPCJSONFields(raw, fields)
				_ = s.validateWebDAVJSONFields(fields)
				_ = s.validateTCPPolicyJSONFields(fields)
				_ = s.validateHTTPTextJSONFields(fields)
				_ = s.validateWOLJSONFields(raw, fields)
			}()
		}
		workers.Wait()
		if !reflect.DeepEqual(fields, before) || !bytes.Equal(raw, snapshot) {
			t.Fatalf("helper mutated shared invocation input/view case%d", i)
		}
	}
}
