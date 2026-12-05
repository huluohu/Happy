package main

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"
)

func TestVersionOnlyWritesOneExplicitLocalResponse(t *testing.T) {
	var out bytes.Buffer
	if err := runVersion([]string{"--json"}, &out); err != nil {
		t.Fatal(err)
	}
	var info map[string]string
	if err := json.Unmarshal(out.Bytes(), &info); err != nil || len(info) != 5 || info["goos"] == "" || info["goarch"] == "" {
		t.Fatalf("%q %v", out.String(), err)
	}
	out.Reset()
	if err := runVersion(nil, &out); err != nil || !strings.HasPrefix(out.String(), "Happy ") || strings.Count(out.String(), "\n") != 1 {
		t.Fatalf("%q %v", out.String(), err)
	}
	for _, args := range [][]string{{"--json", "--json"}, {"--help"}, {"not-an-option"}} {
		out.Reset()
		if err := runVersion(args, &out); err == nil || out.Len() != 0 || strings.Contains(err.Error(), "not-an-option") {
			t.Fatalf("%q %v", out.String(), err)
		}
	}
}
