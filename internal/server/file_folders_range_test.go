package server

import "testing"

func TestFolderRangeSelectsSingleIntervalWithIfRange(t *testing.T) {
	const etag = `"matches"`
	cases := []struct {
		header, condition string
		size              int64
		start, end        int64
		partial, valid    bool
	}{
		{"", "", 12, 0, 12, false, true},
		{"bytes=6-", etag, 12, 6, 12, true, true},
		{"bytes=4-7", "", 12, 4, 8, true, true},
		{"bytes=10-99", "", 12, 10, 12, true, true},
		{"bytes=-4", "", 12, 8, 12, true, true},
		{"bytes=-100", "", 12, 0, 12, true, true},
		{"bytes=12-", "", 12, 0, 0, false, false},
		{"bytes=0-", "", 0, 0, 0, false, false},
		{"bytes=9-1", "", 12, 0, 0, false, false},
		{"bytes=0-1,4-5", "", 12, 0, 0, false, false},
		{"bytes=+1-", "", 12, 0, 0, false, false},
		{"bytes=184467440737095516160-", "", 12, 0, 0, false, false},
		{"bytes=6-", `W/"matches"`, 12, 0, 12, false, true},
		{"bytes=6-", `"different"`, 12, 0, 12, false, true},
		{"items=6-", "", 12, 0, 12, false, true},
	}
	for _, c := range cases {
		got, ok := selectFolderRange(c.header, c.condition, etag, c.size)
		if ok != c.valid || (ok && (got.start != c.start || got.end != c.end || got.partial != c.partial)) {
			t.Errorf("%q if %q, size=%d: %+v %v", c.header, c.condition, c.size, got, ok)
		}
	}
}
