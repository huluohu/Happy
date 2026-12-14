package main

import (
	"bytes"
	"testing"
)

func TestCheckManagementTLSClosedArgs(t *testing.T) {
	const op = "check-management-tls"
	if c, e := parseCommand([]string{op}); e != nil || c.Name != op {
		t.Fatal(c, e)
	}
	for _, arg := range []string{"--data=/other", "--listen=0.0.0.0:16666", "--management-ca=/other", "--enable-at-boot", "--start", "/other"} {
		if _, err := parseCommand([]string{op, arg}); err == nil {
			t.Fatal("accepted", arg)
		}
	}
	var b bytes.Buffer
	if run([]string{op, "--help"}, &b) != 0 || !bytes.Contains(b.Bytes(), []byte("Does not enable HTTPS")) {
		t.Fatal("missing check-only help")
	}
}
