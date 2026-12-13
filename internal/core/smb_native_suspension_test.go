package core

import (
	"os"
	"slices"
	"testing"
)

func TestSMBSuspensionCandidateExactRoster(t *testing.T) {
	for _, tc := range []struct {
		version int
		old     []string
		target  string
		ok      bool
	}{
		{1, nil, "reader", true},
		{2, []string{"writer"}, "reader", true},
		{2, []string{"writer", "reader"}, "primary", false},
		{2, []string{"writer"}, "writer", false},
		{2, []string{"writer"}, "absent", false},
		{2, []string{"writer"}, "Reader", false},
	} {
		a, ok := NewNativeSMBAdmission(tc.version, tc.old, map[string]bool{"primary": true, "writer": true, "reader": true})
		if !ok {
			t.Fatal("invalid control")
		}
		before := slices.Clone(tc.old)
		next, ok := a.addSuspension(tc.version, tc.old, tc.target)
		if ok != tc.ok || !slices.Equal(before, tc.old) || a.Count() != 3-len(before) {
			t.Fatal("changed current admission or accepted wrong target")
		}
		if ok {
			want := append(slices.Clone(before), tc.target)
			if !slices.Equal(next, want) || !a.active[tc.target] {
				t.Fatal("lost old suspension or current account")
			}
			next[0] = "changed"
			if !slices.Equal(tc.old, before) {
				t.Fatal("aliased prior roster")
			}
		} else if next != nil {
			t.Fatal("failed plan leaked")
		}
	}
}

func TestSMBSuspensionPipeOnly(t *testing.T) {
	for _, line := range []string{"reader\n", "reader", "reader\r\n", "Reader\n", "reader\nwriter\n", "root\n", "reader\n ", "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\n", "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\n"} {
		r, w, e := os.Pipe()
		if e != nil {
			t.Fatal(e)
		}
		if _, e = w.WriteString(line); e != nil {
			t.Fatal(e)
		}
		w.Close()
		got, ok := ReadNativeSMBTarget(r)
		r.Close()
		if ok != (line == "reader\n" || len(line) == 33) || ok && got+"\n" != line || !ok && got != "" {
			t.Fatal("wrong pipe decision")
		}
	}
	f, e := os.CreateTemp(t.TempDir(), "not-pipe")
	if e != nil {
		t.Fatal(e)
	}
	defer f.Close()
	if _, e = f.WriteString("reader\n"); e != nil {
		t.Fatal(e)
	}
	if _, e = f.Seek(0, 0); e != nil {
		t.Fatal(e)
	}
	if _, ok := ReadNativeSMBTarget(f); ok {
		t.Fatal("accepted regular file")
	}
}
