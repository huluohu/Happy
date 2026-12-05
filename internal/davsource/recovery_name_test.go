package davsource

import (
	"strings"
	"testing"
)

func TestDAVRecoveryCopyNameSafeSibling(t *testing.T) {
	for _, name := range []string{"恢复 副本.txt", "Café 2.txt", "相册🌱 2026.jpg"} {
		if !ValidRecoveryCopyName(name, "Café.txt") {
			t.Errorf("valid sibling rejected: %q", name)
		}
	}
	for _, pair := range [][2]string{
		{"CAfÉ.txt", "Cafe\u0301.txt"},
		{"STRASSE", "Straße"},
		{"re\u0301sume.txt", "existing"},
		{"notes\u202e.txt", "existing"},
		{"\uFFFD.txt", "existing"},
		{" report.txt", "existing"},
		{"report.txt.", "existing"},
		{"report.txt ", "existing"},
		{"%2f.txt", "existing"},
		{"nested/other.txt", "existing"},
		{strings.Repeat("中", 86), "existing"},
	} {
		if ValidRecoveryCopyName(pair[0], pair[1]) {
			t.Errorf("ambiguous sibling accepted: %q => %q", pair[1], pair[0])
		}
	}
}
