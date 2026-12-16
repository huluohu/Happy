package main

import (
	"crypto/rand"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"regexp"
	"slices"
	"time"
)

const frpSTCPProxyName = "happy-peer-stcp"

// Named grants are immutable for a running listener. Service IDs are wire
// identifiers, not display names, and must be safe to insert in FRP TOML.
var frpServiceName = regexp.MustCompile(`^[a-z][a-z0-9-]{0,31}$`)

func validFRPServiceName(name string) bool {
	return frpServiceName.MatchString(name) && name != frpSTCPProxyName &&
		name != frpXTCPProxyName && name != "happy-peer-access"
}

type frpNamedGrant struct{ name, secret string }
type frpNamedGrants [2]frpNamedGrant

func frpSharedServiceGrants(nameA, keyA, nameB, keyB, token string) (frpNamedGrants, bool) {
	if !validFRPServiceName(nameA) || !validFRPServiceName(nameB) || nameA == nameB ||
		!frpLocalDigest.MatchString(keyA) || !frpLocalDigest.MatchString(keyB) ||
		!frpLocalDigest.MatchString(token) || keyA == keyB || keyA == token || keyB == token {
		return frpNamedGrants{}, false
	}
	return frpNamedGrants{{nameA, keyA}, {nameB, keyB}}, true
}

func (grants frpNamedGrants) allows(name, key string) bool {
	for _, grant := range grants {
		if name == grant.name {
			return subtle.ConstantTimeCompare([]byte(key), []byte(grant.secret)) == 1
		}
	}
	return false
}

func renderSTCPPeer(p frpPeer, secret, gateAddress, gatePath string) string {
	if p.role == "relay" {
		return fmt.Sprintf(`bindAddr = "%s"
bindPort = %d
proxyBindAddr = "127.0.0.1"
maxPortsPerClient = 1
transport.tls.force = true
`, p.ip, p.control) + frpPeerShared(p) + fmt.Sprintf(`
[[httpPlugins]]
name = "happy-stcp-admission"
addr = "%s"
path = "%s"
ops = ["NewProxy"]
`, gateAddress, gatePath)
	}
	proxyName := p.service
	if proxyName == "" {
		proxyName = frpSTCPProxyName
	}
	if p.role == "visitor" {
		return frpPeerClientHeader(p) + fmt.Sprintf(`
[[visitors]]
name = "happy-peer-access"
type = "stcp"
serverName = "%s"
secretKey = "%s"
bindAddr = "127.0.0.1"
bindPort = %d
`, proxyName, secret, p.visitor)
	}
	return frpPeerClientHeader(p) + fmt.Sprintf(`
[[proxies]]
name = "%s"
type = "stcp"
secretKey = "%s"
localIP = "127.0.0.1"
localPort = %d
`, proxyName, secret, p.target)
}

// NewProxy is a fail-closed hook in official frps v0.72.0: a rejected or
// unavailable hook result prevents registration. STCP must never inherit a
// general TCP/UDP data listener just because a peer has valid mTLS and token.
func openPrivateFRPAdmission(control int, xtcp bool) (string, string, func(), error) {
	return openPinnedPrivateFRPAdmission(control, xtcp, "")
}

func openPinnedPrivateFRPAdmission(control int, xtcp bool, pinnedSecret string) (string, string, func(), error) {
	return openPrivateFRPAdmissionWithServices(control, xtcp, pinnedSecret, frpNamedGrants{})
}

func openPrivateFRPAdmissionWithServices(control int, xtcp bool, pinnedSecret string, grants frpNamedGrants) (addr, path string, stop func(), err error) {
	return openLoopbackFRPAdmission([]int{control}, "stcp", func(path string) http.HandlerFunc {
		return privateFRPAdmissionWithServices(path, xtcp, pinnedSecret, grants)
	})
}

func openLoopbackFRPAdmission(occupied []int, namespace string, handler func(string) http.HandlerFunc) (addr, path string, stop func(), err error) {
	for i := 0; i < 4; i++ {
		lis, e := net.Listen("tcp4", "127.0.0.1:0")
		if e != nil {
			return "", "", nil, e
		}
		if slices.Contains(occupied, lis.Addr().(*net.TCPAddr).Port) {
			lis.Close()
			continue
		}
		path = "/" + namespace + "-" + rand.Text()
		srv := &http.Server{Handler: handler(path), ReadTimeout: 2 * time.Second,
			ReadHeaderTimeout: time.Second, WriteTimeout: 2 * time.Second, IdleTimeout: time.Second, MaxHeaderBytes: 4096}
		done := make(chan struct{})
		go func() { defer close(done); _ = srv.Serve(lis) }()
		return lis.Addr().String(), path, func() { _ = srv.Close(); <-done }, nil
	}
	return "", "", nil, errors.New("stcp_admission_port")
}

func privateFRPAdmissionHandler(path string, xtcp bool) http.HandlerFunc {
	return pinnedPrivateFRPAdmissionHandler(path, xtcp, "")
}

func pinnedPrivateFRPAdmissionHandler(path string, xtcp bool, pinnedSecret string) http.HandlerFunc {
	return privateFRPAdmissionWithServices(path, xtcp, pinnedSecret, frpNamedGrants{})
}

func privateFRPAdmissionWithServices(path string, xtcp bool, pinnedSecret string, grants frpNamedGrants) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost || r.URL.Path != path || r.Header.Get("Content-Type") != "application/json" ||
			r.URL.Query().Get("op") != "NewProxy" || r.URL.Query().Get("version") != "0.1.0" {
			http.NotFound(w, r)
			return
		}
		body := http.MaxBytesReader(w, r.Body, 16384)
		defer body.Close()
		var data struct {
			Version string `json:"version"`
			Op      string `json:"op"`
			Content struct {
				Name   string `json:"proxy_name"`
				Type   string `json:"proxy_type"`
				Port   int    `json:"remote_port"`
				Secret string `json:"sk"`
			} `json:"content"`
		}
		decoder := json.NewDecoder(body)
		var tail any
		permitted := decoder.Decode(&data) == nil && decoder.Decode(&tail) == io.EOF &&
			data.Version == "0.1.0" && data.Op == "NewProxy" && data.Content.Port == 0 &&
			frpLocalDigest.MatchString(data.Content.Secret)
		if permitted {
			switch {
			case grants != (frpNamedGrants{}):
				permitted = !xtcp && pinnedSecret == "" && data.Content.Type == "stcp" && grants.allows(data.Content.Name, data.Content.Secret)
			default:
				permitted = (pinnedSecret == "" || subtle.ConstantTimeCompare([]byte(data.Content.Secret), []byte(pinnedSecret)) == 1) &&
					((data.Content.Type == "stcp" && data.Content.Name == frpSTCPProxyName) ||
						(xtcp && data.Content.Type == "xtcp" && data.Content.Name == frpXTCPProxyName))
			}
		}
		w.Header().Set("Content-Type", "application/json")
		if permitted {
			io.WriteString(w, `{"unchange":true,"reject":false}`)
		} else {
			io.WriteString(w, `{"unchange":true,"reject":true,"reject_reason":"happy_stcp_proxy_not_admitted"}`)
		}
	}
}
