package main

import (
	"bytes"
	"testing"
)

func TestCLIDisableAtBoot(t *testing.T) {
	if got, err := parseCommand([]string{"disable-at-boot"}); err != nil || got.Name != "disable-at-boot" {
		t.Fatal(got, err)
	}
	for _, opt := range []string{"--enable-at-boot", "--stop", "--force", "--service-user", "unit"} {
		if _, err := parseCommand([]string{"disable-at-boot", opt}); err == nil {
			t.Fatal("unexpected authority", opt)
		}
	}
	var output bytes.Buffer
	if run([]string{"disable-at-boot", "--help"}, &output) != 0 || !bytes.Contains(output.Bytes(), []byte("already stopped")) {
		t.Fatal(output.String())
	}
}
