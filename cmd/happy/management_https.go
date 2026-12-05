package main

import (
	"errors"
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
