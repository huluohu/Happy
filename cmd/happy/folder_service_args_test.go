package main

import (
	"flag"
	"testing"
)

func TestServiceFolderMountArgs(t *testing.T) {
	const root = "--require-enrolled-media-root=/mnt/files"
	const data = "-data=/var/lib/happy"
	for _, tc := range []struct {
		name  string
		args  []string
		valid bool
	}{
		{"ordinary", []string{data}, true},
		{"ordinary-repeated-data", []string{data, "--data", "/other"}, false},
		{"ordinary-default", nil, true},
		{"ordinary-bare-separator", []string{data, "--"}, true},
		{"split-bare-separator", []string{data, root, "--"}, true},
		{"ordinary-positional", []string{data, "typo"}, false},
		{"swallowed-data", []string{"--listen", data}, false},
		{"embedded-not-request", []string{"--listen=" + root}, true},
		{"trailing-after-separator", []string{"--", "other"}, false},
		{"split", []string{data, root}, true},
		{"separate-values", []string{"-require-enrolled-media-root", "/mnt/files", "--data", "/var/lib/happy"}, true},
		{"separator", []string{data, "--", root}, false},
		{"positional", []string{data, "typo", "-require-enrolled-media-root", "/mnt/files"}, false},
		{"swallowed-by-flag", []string{data, "--listen", root}, false},
		{"shadowed-data", []string{data, root, "--data", "/different"}, false},
		{"repeated-data", []string{data, data, root}, false},
		{"swallowed-duplicate", []string{data, "--listen", root, root}, false},
		{"trailing", []string{data, root, "typo"}, false},
		{"without-data", []string{root}, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			fs := flag.NewFlagSet("happy", flag.ContinueOnError)
			fs.String("data", "data", "")
			fs.String("listen", "", "")
			fs.String("require-enrolled-media-root", "", "")
			if err := fs.Parse(tc.args); err != nil {
				t.Fatal(err)
			}
			if validServiceFolderMountArgs(fs, tc.args) != tc.valid {
				t.Fatalf("expected accepted=%v", tc.valid)
			}
		})
	}
}
