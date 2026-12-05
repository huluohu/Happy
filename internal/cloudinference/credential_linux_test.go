//go:build linux

package cloudinference

import (
	"encoding/json"
	"fmt"
	"os"
	"strings"
	"testing"

	"golang.org/x/sys/unix"
)

func TestOpenPrivateInheritedFileHasNoStartupRequestOrCredentialOutput(t *testing.T) {
	path := t.TempDir() + "/owned-inference-input"
	if err := os.WriteFile(path, []byte(dummy+"\n"), 0600); err != nil {
		t.Fatal(err)
	}
	fd, err := unix.Open(path, unix.O_RDONLY, 0)
	if err != nil {
		t.Fatal(err)
	}
	p, err := OpenFromFD(fd)
	if err != nil || p == nil {
		t.Fatalf("owned input refused: %v", err)
	}
	defer p.Close()
	if _, err := unix.FcntlInt(uintptr(fd), unix.F_GETFD, 0); err == nil {
		t.Fatal("consumed file remained open")
	}
	if got := fmt.Sprintf("%#v %+v %s", p, p, p); strings.Contains(got, dummy) {
		t.Fatal("credential exposed")
	}
	if b, err := json.Marshal(p); err != nil || string(b) != "{}" {
		t.Fatal("unexpected serialization")
	}
}
func TestOpenRefusesUnavailableOrNonprivateCredentialInput(t *testing.T) {
	for _, mode := range []os.FileMode{0644, 0660} {
		path := t.TempDir() + "/owned-inference-input"
		if err := os.WriteFile(path, []byte(dummy), mode); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(path, mode); err != nil {
			t.Fatal(err)
		}
		fd, err := unix.Open(path, unix.O_RDONLY, 0)
		if err != nil {
			t.Fatal(err)
		}
		defer unix.Close(fd)
		if p, err := OpenFromFD(fd); p != nil || err != ErrUnavailable {
			t.Fatal("nonprivate descriptor accepted")
		}
	}
	if p, err := OpenFromFD(2); p != nil || err != ErrUnavailable {
		t.Fatal("standard fd accepted")
	}
}

func TestRejectedCredentialDescriptorRemainsUsableByOriginalHolder(t *testing.T) {
	for _, tc := range []struct {
		name    string
		mode    os.FileMode
		flags   int
		content string
	}{
		{"not private", 0644, 0, dummy},
		{"not inherited", 0600, unix.O_CLOEXEC, dummy},
		{"invalid content", 0600, 0, strings.Repeat(" ", 25)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			path := t.TempDir() + "/synthetic-operator-file"
			if err := os.WriteFile(path, []byte(tc.content), tc.mode); err != nil {
				t.Fatal(err)
			}
			fd, err := unix.Open(path, unix.O_RDONLY|tc.flags, 0)
			if err != nil {
				t.Fatal(err)
			}
			defer unix.Close(fd)
			if provider, err := OpenFromFD(fd); provider != nil || err != ErrUnavailable {
				t.Fatal("ineligible descriptor admitted")
			}
			raw := make([]byte, len(tc.content))
			n, err := unix.Pread(fd, raw, 0)
			if err != nil || n != len(raw) || string(raw) != tc.content {
				t.Fatal("caller descriptor did not survive refusal")
			}
		})
	}
}
