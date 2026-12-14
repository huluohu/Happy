package main

import (
	"bytes"
	"strings"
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

func TestCLICheckEnrolledMediaOriginalReceipt(t *testing.T) {
	const op, flag = "check-enrolled-media", "--registration-sha256"
	pin := strings.Repeat("ab", 32)
	for _, args := range [][]string{{op, flag, pin}, {op, flag + "=" + pin}} {
		c, err := parseCommand(args)
		if err != nil || c.Name != op || c.RegistrationSHA256 != pin {
			t.Fatal("original enrollment receipt rejected", err)
		}
	}
	for _, args := range [][]string{{op, flag + "="}, {op, flag, ""}, {op, flag, "bad"}, {op, flag, strings.ToUpper(pin)}, {op, flag, pin[:63]}, {op, flag, pin, flag, pin}, {op, flag, pin, "extra"}, {"start", flag, pin}, {"service-check", flag, pin}} {
		if _, err := parseCommand(args); err == nil {
			t.Fatal("ambiguous receipt or unsupported command accepted")
		}
	}
	var out bytes.Buffer
	if run([]string{op, "--help"}, &out) != 0 || !strings.Contains(out.String(), flag) {
		t.Fatal("missing receipt usage")
	}
}
