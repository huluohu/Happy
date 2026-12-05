package cloudstorage

import (
	"errors"
	"strings"
	"testing"
)

func TestBaiduVerifyBatchBounds(t *testing.T) {
	ref := BaiduFileDigest{Name: "report.txt", Size: 3, SHA256: strings.Repeat("a", 64)}
	different := ref
	different.Name = "other.txt"
	alias := ref
	alias.Name = "Report.txt"
	large := make([]BaiduFileDigest, 5)
	for i := range large {
		large[i] = BaiduFileDigest{Name: string(rune('a'+i)) + ".bin", Size: 16 << 20, SHA256: ref.SHA256}
	}
	for _, in := range [][]BaiduFileDigest{nil, {ref, alias}, large, make([]BaiduFileDigest, 9), {{Name: "a", SHA256: "broken", Size: 3}}} {
		if _, err := baiduVerifyKeys(in); !errors.Is(err, ErrInvalid) {
			t.Errorf("accepted invalid input with %d entries", len(in))
		}
	}
	if keys, err := baiduVerifyKeys([]BaiduFileDigest{ref, different}); err != nil || keys["other.txt"] != 1 || len(keys) != 2 {
		t.Fatalf("bad ordering %v: %v", keys, err)
	}
}
