//go:build linux && (happy_managed_stcp_owner || happy_managed_stcp_helper)

package frpingress

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"golang.org/x/sys/unix"
	"io"
	"os"
	"strings"
)

const managedHelperInputLimit = 96 << 10

type managedHelperBoot struct {
	Version                                     int
	Owner, Boot, Installation, Manifest, Helper [32]byte
	Port                                        int
	Token                                       string
	Cert, Key, CA                               []byte
	Routes                                      []struct {
		Name                 string
		Route, Service, Leaf [32]byte
	}
	Retire struct {
		Service, Request [32]byte
		Version          uint64
	}
}

func parseManagedHelperBoot(r io.Reader) (b managedHelperBoot, err error) {
	raw, err := io.ReadAll(io.LimitReader(r, managedHelperInputLimit+1))
	if err != nil || len(raw) > managedHelperInputLimit {
		return b, ErrRetirementUnavailable
	}
	defer clear(raw)
	if !managedBootJSONUnique(raw) {
		return b, ErrRetirementUnavailable
	}
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	var tail any
	if decoder.Decode(&b) != nil || decoder.Decode(&tail) != io.EOF || b.Version != 1 ||
		b.Owner == ([32]byte{}) || b.Boot == ([32]byte{}) || b.Installation == ([32]byte{}) ||
		b.Manifest == ([32]byte{}) || b.Helper == ([32]byte{}) || b.Port < 1024 || b.Port > 65535 ||
		len(b.Token) != 64 || len(b.Cert) == 0 || len(b.Key) == 0 || len(b.CA) == 0 ||
		b.Retire.Service == ([32]byte{}) || b.Retire.Request == ([32]byte{}) || b.Retire.Version == 0 {
		return managedHelperBoot{}, ErrRetirementUnavailable
	}
	for _, ch := range b.Token {
		if !(ch >= '0' && ch <= '9' || ch >= 'a' && ch <= 'f') {
			return managedHelperBoot{}, ErrRetirementUnavailable
		}
	}
	return b, nil
}

func managedBootJSONUnique(raw []byte) bool {
	d := json.NewDecoder(bytes.NewReader(raw))
	var visit func(int) bool
	visit = func(depth int) bool {
		if depth > 8 {
			return false
		}
		t, err := d.Token()
		if err != nil {
			return false
		}
		switch t {
		case json.Delim('{'):
			seen := map[string]bool{}
			for d.More() {
				k, err := d.Token()
				key, ok := k.(string)
				key = strings.ToLower(key) // encoding/json matches struct fields case-insensitively.
				if err != nil || !ok || seen[key] || !visit(depth+1) {
					return false
				}
				seen[key] = true
			}
			end, err := d.Token()
			return err == nil && end == json.Delim('}')
		case json.Delim('['):
			for d.More() {
				if !visit(depth + 1) {
					return false
				}
			}
			end, err := d.Token()
			return err == nil && end == json.Delim(']')
		default:
			_, delim := t.(json.Delim)
			return !delim
		}
	}
	if !visit(0) {
		return false
	}
	_, err := d.Token()
	return err == io.EOF
}

func managedHelperRoot(fd int) (*os.Root, error) {
	var st unix.Stat_t
	if unix.Fstat(fd, &st) != nil || st.Mode&unix.S_IFMT != unix.S_IFDIR || st.Mode&0777 != 0700 || st.Uid != uint32(os.Geteuid()) {
		return nil, ErrRetirementUnavailable
	}
	unix.CloseOnExec(fd)
	return os.OpenRoot(fmt.Sprintf("/proc/self/fd/%d", fd))
}

// Inherited v3 boot framing: a required mode byte followed by the unchanged
// reviewed JSON. Neither old raw JSON nor a missing mode selects a default.
func writeManagedLaunch(w io.Writer, mode managedStartMode, raw []byte) error {
	if !mode.valid() || len(raw) == 0 || len(raw) > managedHelperInputLimit {
		return ErrRetirementUnavailable
	}
	if n, err := w.Write([]byte{byte(mode)}); err != nil || n != 1 {
		return ErrRetirementUnavailable
	}
	if n, err := w.Write(raw); err != nil || n != len(raw) {
		return ErrRetirementUnavailable
	}
	return nil
}

func readManagedLaunch(r io.Reader) (managedStartMode, managedHelperBoot, error) {
	var prefix [1]byte
	if _, err := io.ReadFull(r, prefix[:]); err != nil || !managedStartMode(prefix[0]).valid() {
		return 0, managedHelperBoot{}, ErrRetirementUnavailable
	}
	b, err := parseManagedHelperBoot(r)
	return managedStartMode(prefix[0]), b, err
}

// The owner reads the complete listener notice before it can submit any
// action. This separate domain cannot be mistaken for a retirement receipt.
func managedBoundNotice(scope ordinaryScope, b managedHelperBoot, mode managedStartMode) [32]byte {
	seal := ordinaryPipeSeal(scope, ordinaryService(b.Retire.Service), b.Retire.Version, b.Retire.Request)
	h := sha256.New()
	h.Write([]byte("happy:managed-stcp:loopback-bound:v3\x00"))
	h.Write([]byte{byte(mode)})
	h.Write(seal[:])
	h.Write(b.Manifest[:])
	h.Write(b.Installation[:])
	h.Write(b.Helper[:])
	h.Write([]byte{byte(b.Port >> 8), byte(b.Port)})
	var reply [32]byte
	copy(reply[:], h.Sum(nil))
	return reply
}
