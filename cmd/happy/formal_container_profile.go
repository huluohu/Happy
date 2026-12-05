package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"happy.local/happy/internal/core"
	"io"
	"net"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"unicode/utf8"
)

// formalContainerProfile is validated deployment intent, NOT proof of Docker,
// network isolation, asset custody, or an issued user authority. This helper is
// intentionally not wired into flags/main or any HTTP endpoint yet.
type formalContainerProfile struct {
	version                                                       int
	listen, bind, network, origin, tlsInput, data, passwordPolicy string
}
type formalContainerHandle struct {
	gateway   *core.Gateway
	tls       *core.ManagementTLS
	closeOnce sync.Once
}

func formalContainerInvalid() error { return errors.New("formal_container_profile_invalid") }
func (p formalContainerProfile) validate() error {
	if p.version != 1 || p.bind == "" || p.network == "" {
		return formalContainerInvalid()
	}
	for _, path := range []string{p.tlsInput, p.data, p.passwordPolicy} {
		if path == "" || len(path) > 4096 || !utf8.ValidString(path) || !filepath.IsAbs(path) || filepath.Clean(path) != path || strings.ContainsAny(path, "\x00\r\n") {
			return formalContainerInvalid()
		}
	}
	if e := dockerDeploymentAdmission(p.listen, p.bind, p.network, p.origin, p.tlsInput, true); e != nil {
		return formalContainerInvalid()
	}
	return nil
}
func parseFormalContainerProfile(raw []byte) (formalContainerProfile, error) {
	var p formalContainerProfile
	if len(raw) == 0 || len(raw) > 16384 || !utf8.Valid(raw) {
		return p, formalContainerInvalid()
	}
	d := json.NewDecoder(bytes.NewReader(raw))
	tok, e := d.Token()
	if e != nil || tok != json.Delim('{') {
		return p, formalContainerInvalid()
	}
	seen := map[string]bool{}
	for d.More() {
		tok, e = d.Token()
		if e != nil {
			return p, formalContainerInvalid()
		}
		key, ok := tok.(string)
		if !ok || seen[key] {
			return p, formalContainerInvalid()
		}
		seen[key] = true
		var value json.RawMessage
		if d.Decode(&value) != nil || bytes.Equal(bytes.TrimSpace(value), []byte("null")) {
			return p, formalContainerInvalid()
		}
		var target *string
		switch key {
		case "version":
			if json.Unmarshal(value, &p.version) != nil {
				return p, formalContainerInvalid()
			}
			continue
		case "listen":
			target = &p.listen
		case "bind":
			target = &p.bind
		case "managementNetwork":
			target = &p.network
		case "origin":
			target = &p.origin
		case "tlsInput":
			target = &p.tlsInput
		case "data":
			target = &p.data
		case "passwordPolicy":
			target = &p.passwordPolicy
		default:
			return p, formalContainerInvalid()
		}
		if json.Unmarshal(value, target) != nil {
			return p, formalContainerInvalid()
		}
	}
	tok, e = d.Token()
	if e != nil || tok != json.Delim('}') || len(seen) != 8 {
		return p, formalContainerInvalid()
	}
	var extra any
	if d.Decode(&extra) != io.EOF {
		return p, formalContainerInvalid()
	}
	if e = p.validate(); e != nil {
		return formalContainerProfile{}, e
	}
	return p, nil
}

// openFormalContainerProfile uses core's locked load, pending/storage checks and
// pre-restoration StartupCheck. It never issues user authority, bootstraps, opens
// a management socket or loads AI/CF/MCP. Main integration is a separate step.
func openFormalContainerProfile(p formalContainerProfile) (*formalContainerHandle, error) {
	if e := p.validate(); e != nil {
		return nil, e
	}
	policy, e := core.LoadAccountPolicy(p.passwordPolicy)
	if e != nil {
		return nil, errors.New("password_policy_unavailable")
	}
	host, port, _ := net.SplitHostPort(p.listen)
	number, _ := strconv.Atoi(port)
	h := &formalContainerHandle{}
	g, e := core.OpenWithOptions(filepath.Join(p.data, "state.json"), core.OpenOptions{
		PasswordPolicy: policy, ManagementHost: host, ManagementPort: number, ManagementNetwork: p.network,
		StartupCheck: func(mode string) error {
			if mode != "local-account" {
				return errors.New("formal_container_owner_required")
			}
			var err error
			h.tls, err = core.LoadManagementTLS(p.tlsInput, p.origin)
			return err
		},
	})
	if e != nil {
		h.Close()
		// Never return OS paths, parser fragments or private state in diagnostics.
		switch e.Error() {
		case "formal_container_owner_required", "management_tls_unavailable", "state_locked", "identity_recovery_required":
			return nil, errors.New(e.Error())
		default:
			return nil, errors.New("formal_container_startup_unavailable")
		}
	}
	h.gateway = g
	return h, nil
}
func (h *formalContainerHandle) Close() {
	if h == nil {
		return
	}
	h.closeOnce.Do(func() {
		if h.gateway != nil {
			h.gateway.Close()
		}
		if h.tls != nil {
			h.tls.Close()
		}
	})
}
