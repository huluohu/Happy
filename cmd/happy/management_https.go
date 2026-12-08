package main

import (
	"errors"
	"path/filepath"
	"runtime"

	"happy.local/happy/internal/core"
	"happy.local/happy/internal/managementorigin"
	"happy.local/happy/internal/passkey"
	"net"
)

func managementNativeAuthority(listen, containerBind, network, origin, input, passOrigin, rp string) (string, error) {
	if origin == "" && input == "" {
		return passkeyNativeAuthority(listen, containerBind, network, passOrigin, rp)
	}
	bad := errors.New("management_tls_configuration_invalid")
	if origin == "" || input == "" || !validManagementAddress(listen) {
		return "", bad
	}
	u, e := managementorigin.Parse(origin)
	if e != nil {
		return "", bad
	}
	_, port, _ := net.SplitHostPort(listen)
	if u.Port() != port {
		return "", bad
	}
	if passOrigin != "" || rp != "" {
		if passOrigin != origin {
			return "", bad
		}
		m, e := passkey.New(passkey.Config{Origin: passOrigin, RPID: rp})
		if e != nil {
			return "", bad
		}
		m.Close()
	}
	return u.Host, nil
}

// containerManagedTLSReceiver is intentionally limited to the existing private
// HTTPS application-state location. Other mounted inputs remain static.
func containerManagedTLSReceiver(data, input, origin, bind, network string) bool {
	if runtime.GOOS != "linux" || data == "" || bind == "" || origin == "" {
		return false
	}
	dir, err := filepath.Abs(data)
	_, private := core.PrivateNetworkPrefix(network)
	return err == nil && dir != "/" && private && input == filepath.Join(dir, "management-tls.json")
}
