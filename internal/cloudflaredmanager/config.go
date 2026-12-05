package cloudflaredmanager

import (
	"encoding/json"
	"net"
	"net/url"
	"regexp"
	"strconv"
	"strings"
)

// Definition is detached public metadata. Core must derive Origin from an
// approved Happy service; this package alone grants no live execution authority.
type Definition struct {
	TunnelID   string `json:"tunnelID"`
	Hostname   string `json:"hostname"`
	Origin     string `json:"origin"`
	OriginHost string `json:"originHost"`
}

var tunnelUUID = regexp.MustCompile(`^[a-f0-9]{8}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{12}$`)
var hostLabel = regexp.MustCompile(`^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$`)

// ValidTunnelID requires a canonical, non-nil tunnel UUID. It does not grant
// account authority; the credential loader must bind the same exact identity.
func ValidTunnelID(s string) bool {
	return tunnelUUID.MatchString(s) && s != "00000000-0000-0000-0000-000000000000"
}

func validHostname(s string) bool {
	if len(s) < 1 || len(s) > 253 || net.ParseIP(s) != nil {
		return false
	}
	for _, p := range strings.Split(s, ".") {
		if !hostLabel.MatchString(p) {
			return false
		}
	}
	return true
}
func renderDefinition(d Definition) ([]byte, error) {
	if !ValidTunnelID(d.TunnelID) || !validHostname(d.Hostname) {
		return nil, ErrInvalid
	}
	u, e := url.Parse(d.Origin)
	if e != nil || u.Scheme != "http" || u.Hostname() != "127.0.0.1" || u.User != nil || u.Path != "" || u.RawPath != "" || u.RawQuery != "" || u.ForceQuery || u.Fragment != "" || u.Opaque != "" || u.String() != d.Origin {
		return nil, ErrInvalid
	}
	port, e := strconv.Atoi(u.Port())
	if e != nil || port < 1024 || port > 65535 || strconv.Itoa(port) != u.Port() {
		return nil, ErrInvalid
	}
	h, p, e := net.SplitHostPort(d.OriginHost)
	if e != nil || !validHostname(h) || p != u.Port() {
		return nil, ErrInvalid
	}
	// JSON is an official config-file input (YAML parser accepts JSON); there is
	// no string interpolation, config fragment or caller-supplied extra key.
	return json.Marshal(map[string]any{"tunnel": d.TunnelID, "ingress": []any{map[string]any{"hostname": d.Hostname, "service": d.Origin, "originRequest": map[string]any{"httpHostHeader": d.OriginHost, "connectTimeout": "5s"}}, map[string]any{"service": "http_status:404"}}})
}

// ValidateDefinition checks only the constrained generated configuration shape;
// unlike Component.ValidateIngress it does not invoke the official validator.
func ValidateDefinition(d Definition) error { _, e := renderDefinition(d); return e }
