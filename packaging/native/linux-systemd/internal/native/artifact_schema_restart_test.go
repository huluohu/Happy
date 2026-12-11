package native

import (
	"context"
	"encoding/json"
	"testing"
)

type schemaContractReader struct {
	*FakeServiceReader
	schema int
}

func (f *schemaContractReader) InspectOwnData(context.Context, Release) (Inspection, error) {
	f.inspected++
	out := enrolledInspection(0)
	out.Source.Schema = f.schema
	out.Candidate = out.Source
	return out, nil
}

func TestServiceCheckRequiresSelectedArtifactReadProfile(t *testing.T) {
	for _, c := range []struct {
		name            string
		ceiling, schema int
		admit           bool
	}{
		{"legacy reads own", 17, 17, true}, {"legacy refuses future supported elsewhere", 17, 19, false},
		{"files reads legacy", 19, 17, true}, {"files reads own", 19, 19, true}, {"files refuses schema36", 19, 36, false},
	} {
		t.Run(c.name, func(t *testing.T) {
			reader := goodServiceReader()
			profile := legacy17Schemas
			if c.ceiling == 19 {
				profile = current19Schemas
			}
			reader.r.Manifest.StateReadSchemas = append([]int{}, profile...)
			reader.r.Manifest.StateWriteCeiling = c.ceiling
			// Real Linux verifies this from exact on-disk manifest bytes; the
			// controller fixture supplies its corresponding synthetic identity.
			body, err := json.Marshal(reader.r.Manifest)
			if err != nil {
				t.Fatal(err)
			}
			reader.r.ManifestSHA256 = digest(body)
			reader.a.ManifestSHA256 = reader.r.ManifestSHA256
			if err := ServiceCheck(context.Background(), &schemaContractReader{reader, c.schema}); (err == nil) != c.admit || reader.inspected != 1 {
				t.Fatalf("selected ceiling=%d schema=%d: admit=%v err=%v observed=%d", c.ceiling, c.schema, c.admit, err, reader.inspected)
			}
		})
	}
}
