package iconlibrary

import (
	"bytes"
	"image"
	"image/png"
	"strings"
	"testing"
)

func TestRebuiltVectorValidation(t *testing.T) {
	good := []byte(`<svg viewBox="0 0 24 24"><path d="M1 1 L2 2"/></svg>`)
	a, e := Normalize(good)
	if e != nil {
		t.Fatal(e)
	}
	b, e := Normalize(a.Data)
	if e != nil || !bytes.Equal(a.Data, b.Data) {
		t.Fatal("not canonical")
	}
	for _, v := range []string{`<svg><script/></svg>`, `<svg onload="evil()"/>`, `<svg><image href="https://example.org"/></svg>`, `<!DOCTYPE svg><svg/>`, `<svg><path fill="url(#x)"/></svg>`, `<svg><path d="NaN"/></svg>`, `<svg><foreignObject/></svg>`, `<svg xmlns:x="http://evil"><x:path/></svg>`, `<svg/><svg/>`, `<svg><g><g><g/></g></g></svg>junk`} {
		if _, e := Normalize([]byte(v)); e == nil {
			t.Errorf("accepted %s", v)
		}
	}
	if _, e := Normalize(make([]byte, MaxInputBytes+1)); e == nil {
		t.Fatal("unbounded")
	}
}
func TestRebuiltMetadata(t *testing.T) {
	if !validMetadata("Home", []string{"Happy"}) || validMetadata(" bad", nil) || validMetadata("Home", []string{"A", "a"}) || validMetadata("Home\u202e", nil) {
		t.Fatal("metadata contract")
	}
}

func TestRebuiltAssetBudgets(t *testing.T) {
	for _, raw := range []string{`<svg><path d="M1e999 0"/></svg>`, `<svg width="NaN"/>`, `<svg><g style="fill:red"/></svg>`, `<svg><use href="#x"/></svg>`, `<svg><!--hidden--></svg>`, `<svg><path d="M0 0"/><animate/></svg>`} {
		if _, e := Normalize([]byte(raw)); e == nil {
			t.Fatalf("accepted %q", raw)
		}
	}
	nested := `<svg>` + strings.Repeat(`<g>`, 17) + strings.Repeat(`</g>`, 17) + `</svg>`
	if _, e := Normalize([]byte(nested)); e == nil {
		t.Fatal("unbounded nesting")
	}
	nodes := `<svg>` + strings.Repeat(`<path d="M0 0"/>`, 512) + `</svg>`
	if _, e := Normalize([]byte(nodes)); e == nil {
		t.Fatal("unbounded elements")
	}
	for _, size := range []int{1, 512, 513} {
		var b bytes.Buffer
		if e := png.Encode(&b, image.NewRGBA(image.Rect(0, 0, size, 1))); e != nil {
			t.Fatal(e)
		}
		_, e := Normalize(b.Bytes())
		if (e == nil) != (size <= 512) {
			t.Fatalf("size %d: %v", size, e)
		}
	}
}

func TestRebuiltCommandTokenBudget(t *testing.T) {
	for _, count := range []int{4093, 4094, 5000} {
		_, e := Normalize([]byte(`<svg><path d="M0 0` + strings.Repeat("Z", count) + `"/></svg>`))
		if (e == nil) != (count <= 4093) {
			t.Fatalf("command count %d: %v", count, e)
		}
	}
}
