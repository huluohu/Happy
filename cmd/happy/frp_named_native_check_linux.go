//go:build linux

package main

import (
	"os"
	"runtime"
	"syscall"

	"golang.org/x/sys/unix"
)

const frpNamedNativeCheckCommand = "frp-named-native-check"

// These pins are the executable member hashes, not the archive digests or
// untrusted host sidecars. They are for upstream Linux FRP v0.72.0.
func namedNativeFRPPins(arch string) ([2]string, bool) {
	switch arch {
	case "amd64":
		return [2]string{
			"522352244a4872beaa0ad6fa136c8cc8d2e993e72bcf49f9c8a1d9683770d80e",
			"4ad311e0630cf12945041143b926f515458836e896ff93c253d43c98cf304b89",
		}, true
	case "arm64":
		return [2]string{
			"b92f35651f25c45a414542d72150474688b6320af03192febcb418e0b4cf2644",
			"07d0a010dc60ba759d857365307a89dce1df215c5cdddee92ce355140461bf18",
		}, true
	default:
		return [2]string{}, false
	}
}

func checkNamedNativeFRPBinaries(arch string, sidecar func(string) string, checkBytes func(string, string) bool) bool {
	pins, ok := namedNativeFRPPins(arch)
	if !ok {
		return false
	}
	for i, path := range [2]string{managedFRPVisitorBinary, managedFRPRelayBinary} {
		if sidecar(path) != pins[i] || !checkBytes(path, pins[i]) {
			return false
		}
	}
	return true
}

func namedNativeFRPSidecar(path string) string {
	for i, name := range [2]string{path, path + ".sha256"} {
		st, err := os.Lstat(name)
		if err != nil || !st.Mode().IsRegular() || st.Mode()&(os.ModeSetuid|os.ModeSetgid|os.ModeSticky) != 0 {
			return ""
		}
		meta, ok := st.Sys().(*syscall.Stat_t)
		perm := st.Mode().Perm()
		if !ok || meta.Uid != 0 || meta.Gid != 0 || meta.Nlink != 1 ||
			i == 0 && perm != 0755 || i == 1 && perm != 0644 && perm != 0444 {
			return ""
		}
		// The installed public helper is never a privileged executable.
		if i == 0 {
			if _, err := unix.Lgetxattr(name, "security.capability", nil); err != unix.ENODATA {
				return ""
			}
		}
	}
	return managedFRPPackageDigest(path)
}

// Silent, read-only operator preflight for the optional native HTTPS service.
// It cannot write a unit or manifest, initialize a pair, or start a process.
func runFRPNamedNativeCheck(args []string) error {
	if os.Geteuid() == 0 || runManagementTLSCheck(args) != nil ||
		!checkNamedNativeFRPBinaries(runtime.GOARCH, namedNativeFRPSidecar, trustedFRPVisitorBinary) {
		return errNamedRelayBinding
	}
	return nil
}
