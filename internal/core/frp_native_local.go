package core

import (
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
)

type NativeFRPLocalProfile struct {
	Version      int    `json:"version"`
	ServerBinary string `json:"serverBinary"`
	ServerSHA256 string `json:"serverSHA256"`
	ClientBinary string `json:"clientBinary"`
	ClientSHA256 string `json:"clientSHA256"`
	ControlPort  int    `json:"controlPort"`
	RelayPort    int    `json:"relayPort"`
	TargetPort   int    `json:"targetPort"`
	Mode         string `json:"mode"`
	FastLink     bool   `json:"fastLink,omitempty"`
}
type NativeFRPLocalStatus struct {
	Enabled    bool   `json:"enabled"`
	Running    bool   `json:"running"`
	Mode       string `json:"mode,omitempty"`
	LocalRelay string `json:"localRelay,omitempty"`
}

var nativeFRPLocalHash = regexp.MustCompile(`^[a-f0-9]{64}$`)

func LoadNativeFRPLocalProfile(path string, managementPort int) (NativeFRPLocalProfile, error) {
	invalid := func() (NativeFRPLocalProfile, error) {
		return NativeFRPLocalProfile{}, fail("frp_native_local_profile_invalid")
	}
	absolute := func(s string) bool {
		return filepath.IsAbs(s) && filepath.Clean(s) == s && len(s) <= 4096 && !strings.ContainsAny(s, "\x00\r\n")
	}
	if runtime.GOOS != "linux" || !absolute(path) || managementPort < 1024 || managementPort > 65535 {
		return invalid()
	}
	raw, e := readLocalPrivateInput(path, 8192)
	if e != nil {
		return invalid()
	}
	defer clear(raw)
	var p NativeFRPLocalProfile
	if strictObject(raw, map[string]bool{"version": true, "serverBinary": true, "serverSHA256": true, "clientBinary": true, "clientSHA256": true,
		"controlPort": true, "relayPort": true, "targetPort": true, "mode": true, "fastLink": true}, &p) != nil ||
		p.Version != 1 || !absolute(p.ServerBinary) || !absolute(p.ClientBinary) || p.ServerBinary == p.ClientBinary ||
		!nativeFRPLocalHash.MatchString(p.ServerSHA256) || !nativeFRPLocalHash.MatchString(p.ClientSHA256) || p.ServerSHA256 == p.ClientSHA256 {
		return invalid()
	}
	switch p.Mode {
	case "tcp", "udp", "stcp", "sudp":
	default:
		return invalid()
	}
	used := map[int]bool{managementPort: true}
	for _, port := range []int{p.ControlPort, p.RelayPort, p.TargetPort} {
		if port < 1024 || port > 65535 || used[port] {
			return invalid()
		}
		used[port] = true
	}
	return p, nil
}
