package core

import (
	"encoding/json"
	"fmt"
	"reflect"
	"strings"
	"sync"
	"testing"
)

var schemaCacheValidJSON = []byte(`{"name":"schema-fixture","listen":"127.0.0.1:24431","target":"127.0.0.1:24432","enabled":false}`)

func TestSpecSchemaMetadataOnlyStaticTags(t *testing.T) {
	expected := map[string]bool{}
	typ := reflect.TypeOf(Spec{})
	for i := 0; i < typ.NumField(); i++ {
		key, _, _ := strings.Cut(typ.Field(i).Tag.Get("json"), ",")
		expected[key] = true
	}
	if !reflect.DeepEqual(specJSONFields, expected) {
		t.Fatal("schema cache differs from declared Spec tags")
	}
	before, _ := json.Marshal(specJSONFields)
	var value Spec
	_ = json.Unmarshal([]byte(`{"userSuppliedNotASchemaField":true}`), &value)
	after, _ := json.Marshal(specJSONFields)
	if string(before) != string(after) {
		t.Fatal("user input mutated shared schema metadata")
	}
}

func TestSpecSchemaMetadataAllocationBudget(t *testing.T) {
	var decodeErr error
	allocations := testing.AllocsPerRun(32, func() { var value Spec; decodeErr = json.Unmarshal(schemaCacheValidJSON, &value) })
	if decodeErr != nil {
		t.Fatal(decodeErr)
	}
	// Go1.27.4 is project-pinned. This regression reserves a measurable reduction
	// from the original~160 allocations, not a claim about production CPU or TTLs.
	if allocations > 135 {
		t.Fatalf("rebuilding immutable Spec schema metadata: %.0f allocations; budget135", allocations)
	}
	t.Logf("same-input decoder allocations %.0f", allocations)
}
func TestSpecSchemaCacheKeepsEachInputClosed(t *testing.T) {
	cases := []string{
		`{"name":"a","listen":"127.0.0.1:24431","target":"127.0.0.1:24432","enabled":false,"future":true}`,
		`{"name":"a","name":"b","listen":"127.0.0.1:24431","target":"127.0.0.1:24432","enabled":false}`,
		`{"Name":"a","listen":"127.0.0.1:24431","target":"127.0.0.1:24432","enabled":false}`,
		`{"name":"a","listen":"127.0.0.1:24431","target":"127.0.0.1:24432","enabled":"false"}`,
		`{"kind":"tcp","name":"a","listen":"127.0.0.1:24431","target":"127.0.0.1:24432","enabled":false,"grpc":null}`,
		`{"kind":"tcp","name":"a","listen":"127.0.0.1:24431","target":"127.0.0.1:24432","enabled":false,"GRPC":null}`,
		`{"kind":"tcp","name":"a","listen":"127.0.0.1:24431","target":"127.0.0.1:24432","enabled":false,"webdav":null}`,
		`{"name":"a","listen":"127.0.0.1:24431","target":"127.0.0.1:24432","enabled":false,"httpText":null}`,
		`{"name":"a","listen":"127.0.0.1:24431","target":"127.0.0.1:24432","enabled":false,"tcpMaxConnections":null}`,
		`{"name":"a","listen":"127.0.0.1:24431","target":"127.0.0.1:24432","enabled":false,"tcpMaxConnections":1.5}`,
		`{"kind":"tcp","name":"a","listen":"127.0.0.1:24431","target":"127.0.0.1:24432","enabled":false,"wol":null}`,
	}
	for i, raw := range cases {
		t.Run(fmt.Sprint(i), func(t *testing.T) {
			var value Spec
			if e := json.Unmarshal(schemaCacheValidJSON, &value); e != nil {
				t.Fatal(e)
			}
			if e := json.Unmarshal([]byte(raw), &value); e == nil {
				t.Fatal("previous valid input cached away a new strict failure", raw)
			}
			var next Spec
			if e := json.Unmarshal(schemaCacheValidJSON, &next); e != nil || next.Name != "schema-fixture" {
				t.Fatal("bad input poisoned immutable schema", next, e)
			}
		})
	}
	// Preserve the pre-existing legacy omission/merge behavior, not a new atomic
	// replacement promise. Dedicated grpc/webdav tests keep their clean replacement.
	value := Spec{Kind: "tcp", Name: "before", TCPMaxConnections: 3, TCPIdleSeconds: 30}
	if e := json.Unmarshal(schemaCacheValidJSON, &value); e != nil || value.Name != "schema-fixture" || value.TCPMaxConnections != 3 || value.TCPIdleSeconds != 30 {
		t.Fatal("legacy merge changed", value, e)
	}
}
func TestSpecSchemaCacheConcurrentReadOnly(t *testing.T) {
	var workers sync.WaitGroup
	for i := 0; i < 16; i++ {
		workers.Add(1)
		go func() {
			defer workers.Done()
			for j := 0; j < 8; j++ {
				var value Spec
				if e := json.Unmarshal(schemaCacheValidJSON, &value); e != nil {
					t.Error(e)
				}
				if e := json.Unmarshal([]byte(`{"unlisted":true}`), &value); e == nil {
					t.Error("unknown field allowed")
				}
			}
		}()
	}
	workers.Wait()
}
func BenchmarkSpecClosedDecode(b *testing.B) {
	b.ReportAllocs()
	for i := 0; i < b.N; i++ {
		var value Spec
		if e := json.Unmarshal(schemaCacheValidJSON, &value); e != nil {
			b.Fatal(e)
		}
	}
}
