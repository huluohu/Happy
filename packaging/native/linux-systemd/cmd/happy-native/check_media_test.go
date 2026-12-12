package main

import (
	"bytes"
	"testing"
)

func TestCLICheckEnrolledMedia(t *testing.T) {
	const op = "check-enrolled-media"
	if c, err := parseCommand([]string{op}); err != nil || c.Name != op {
		t.Fatal(c, err)
	}
	for _, arg := range []string{"--data", "--registration-sha256", "--start", "--enable-at-boot", "--service-user", "/other"} {
		if _, err := parseCommand([]string{op, arg}); err == nil {
			t.Fatal("unexpected option", arg)
		}
	}
	var buf bytes.Buffer
	if run([]string{op, "--help"}, &buf) != 0 || !bytes.Contains(buf.Bytes(), []byte("already stopped")) {
		t.Fatal(buf.String())
	}
}
