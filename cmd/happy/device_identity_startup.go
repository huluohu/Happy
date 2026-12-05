package main

import (
	"errors"
	"happy.local/happy/internal/core"
	"happy.local/happy/internal/managementorigin"
	"happy.local/happy/internal/passkey"
)

// Pure native metadata admission: never opens a key file, account store or
// listener. Existing managementNativeAuthority still validates the exact bind.
func validateDeviceAuthorizationStartup(enabled bool, origin, input, passOrigin, rp string) error {
	if !enabled {
		return nil
	}
	bad := errors.New("device_authorization_configuration_invalid")
	if _, e := managementorigin.Parse(origin); e != nil || input == "" || passOrigin != origin || rp == "" {
		return bad
	}
	verifier, e := passkey.New(passkey.Config{Origin: passOrigin, RPID: rp})
	if e != nil {
		return bad
	}
	verifier.Close()
	return nil
}
func deviceAuthorizationAccountAdmission(enabled bool, mode string) error {
	if enabled && mode != "local-account" {
		return errors.New("device_authorization_formal_identity_required")
	}
	return nil
}
func configureDeviceAuthorizationStartup(g *core.Gateway, enabled bool) error {
	if !enabled {
		return nil
	}
	if g == nil {
		return errors.New("device_authorization_unavailable")
	}
	if e := deviceAuthorizationAccountAdmission(true, g.AuthenticationMode()); e != nil {
		return e
	}
	// Only reached after the existing fixed-origin HTTPS Passkey configuration.
	// The core independently rechecks HTTPS/native runtime and closed state schema.
	return g.ConfigureDeviceAuthorization()
}
