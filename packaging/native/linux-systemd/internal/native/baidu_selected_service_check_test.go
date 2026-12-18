package native

import (
	"context"
	"encoding/json"
	"testing"
)

type selectedPrecheckFixture struct {
	*FakeServiceReader
	observation Inspection
}

func (f *selectedPrecheckFixture) InspectOwnData(context.Context, Release) (Inspection, error) {
	f.inspected++
	return f.observation, nil
}

func TestBaiduSelectedServiceCheckRequiresFreshManagedActivation(t *testing.T) {
	r, _, _, approval, _ := baiduOwnedOptInFixture(t)
	_, wire := httpsProfileFixture()
	raw, err := json.Marshal(wire)
	if err != nil {
		t.Fatal(err)
	}
	observation, err := parseReleaseInspection(r, raw)
	if err != nil {
		t.Fatal(err)
	}
	makeReader := func() *selectedPrecheckFixture {
		f := goodServiceReader()
		f.r = r
		f.a.ReleaseID, f.a.BinarySHA256, f.a.HelperSHA256, f.a.ManifestSHA256 = r.ID, r.BinarySHA256, r.HelperSHA256, r.ManifestSHA256
		f.a.UnitSHA256 = approval.UnitSHA
		f.a.State = "start-authorized"
		f.s.Executable.ExeSHA256 = r.HelperSHA256
		return &selectedPrecheckFixture{f, observation}
	}
	ctx := context.Background()
	f := makeReader()
	if e := ServiceCheckBaiduManaged(ctx, f); e != nil || f.inspected != 1 {
		t.Fatalf("managed selected pre-check refused: %v", e)
	}
	for name, mutate := range map[string]func(*FakeServiceReader){
		"old ready activation": func(f *FakeServiceReader) { f.a.State = "ready" },
		"other boot":           func(f *FakeServiceReader) { f.s.BootID += "-other" },
		"ordinary unit": func(f *FakeServiceReader) {
			ordinary, e := RenderUnit(r, goodOwner())
			if e != nil {
				t.Fatal(e)
			}
			f.a.UnitSHA256 = digest(ordinary)
		},
		"other UID": func(f *FakeServiceReader) { f.s.EUID++ },
	} {
		t.Run(name, func(t *testing.T) {
			f := makeReader()
			mutate(f.FakeServiceReader)
			if e := ServiceCheckBaiduManaged(ctx, f); e == nil || f.inspected != 0 {
				t.Fatal("noncurrent activation was inspected or admitted")
			}
		})
	}
	f = makeReader()
	if e := ServiceCheck(ctx, f); e == nil || f.inspected != 0 {
		t.Fatal("ordinary service check admitted the separately selected unit")
	}
}
