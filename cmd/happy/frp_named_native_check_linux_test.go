//go:build linux

package main

import (
	"reflect"
	"testing"
)

func TestNamedNativeFRPRequiresBothOfficialBinaryBytePins(t *testing.T) {
	// Independently retained upstream archive member hashes.
	const pc = "522352244a4872beaa0ad6fa136c8cc8d2e993e72bcf49f9c8a1d9683770d80e"
	const ps = "4ad311e0630cf12945041143b926f515458836e896ff93c253d43c98cf304b89"
	for _, tc := range []struct {
		name, arch, c, s string
		badBytes         bool
		want             []string
		ok               bool
	}{
		{"exact", "amd64", pc, ps, false, []string{pc, ps}, true},
		{"self-chosen sidecar", "amd64", pc, pc, false, []string{pc}, false},
		{"right sidecar wrong bytes", "amd64", pc, ps, true, []string{pc, ps}, false},
		{"wrong architecture", "arm64", pc, ps, false, nil, false},
		{"unsupported architecture", "386", pc, ps, false, nil, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var read []string
			sidecar := func(path string) string {
				switch path {
				case managedFRPVisitorBinary:
					return tc.c
				case managedFRPRelayBinary:
					return tc.s
				default:
					t.Fatalf("unexpected path: %q", path)
					return ""
				}
			}
			check := func(path, pin string) bool {
				read = append(read, pin)
				return path != managedFRPRelayBinary || !tc.badBytes
			}
			if got := checkNamedNativeFRPBinaries(tc.arch, sidecar, check); got != tc.ok || !reflect.DeepEqual(read, tc.want) {
				t.Fatalf("admission=%v reads=%v", got, read)
			}
		})
	}
}
