package main

import (
	"errors"
	"happy.local/happy/internal/core"
	"happy.local/happy/internal/passkey"
	"net"
	"net/url"
)

// configurePasskeyStartup accepts only explicit operator RP metadata. It neither
// changes a listener nor relaxes the HTTP Host/TLS gate. main owns the disabled
// default, special-mode flag exclusion and the pre-existing Gateway Close defer.
func configurePasskeyStartup(g *core.Gateway, origin, rpID string) error {
	if origin == "" && rpID == "" {
		return nil
	}
	if g == nil || origin == "" || rpID == "" {
		return errors.New("passkey_config_invalid")
	}
	return g.ConfigurePasskeys(passkey.Config{Origin: origin, RPID: rpID})
}

// passkeyNativeAuthority separates a single operator-chosen localhost authority
// from the already validated literal socket bind. This is development HTTP only;
// no production TLS chain, remote bind, proxy trust or host alias is implied.
func passkeyNativeAuthority(listen, containerBind, managementNetwork, origin, rpID string) (string, error) {
	if origin == "" && rpID == "" {
		return listen, nil
	}
	m, e := passkey.New(passkey.Config{Origin: origin, RPID: rpID})
	if e != nil {
		return "", errors.New("passkey_config_invalid")
	}
	m.Close()
	u, e := url.Parse(origin)
	if e != nil {
		return "", errors.New("passkey_config_invalid")
	}
	if u.Scheme == "https" {
		return "", errors.New("passkey_https_listener_unavailable")
	}
	host, port, e := net.SplitHostPort(listen)
	if e != nil || host != "127.0.0.1" || !validManagementAddress(listen) || containerBind != "" || managementNetwork != "" || rpID != "localhost" || u.Hostname() != "localhost" || u.Port() != port || u.Host != "localhost:"+port {
		return "", errors.New("passkey_localhost_bind_invalid")
	}
	return u.Host, nil
}
