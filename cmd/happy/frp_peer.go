package main

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"time"

	"happy.local/happy/internal/core"
	"happy.local/happy/internal/frpingress"
)

const frpPeerCommand = "frp-peer"

var errFRPPeerUsage = errors.New("frp_peer_usage")
var errFRPPeerMaterial = errors.New("frp_peer_credentials_invalid")

type frpPeer struct {
	role, mode, binary, digest, credentials string
	ip                                      netip.Addr
	control, relay, target, visitor, stun   int
	relayPorts                              []int
	standardLink                            bool
	statusDir, probeSHA, service            string
	namedTLSHost                            string
}

func parseFRPPeer(args []string) (frpPeer, error) {
	var p frpPeer
	if len(args) < 7 || len(args) > 13 {
		return p, errFRPPeerUsage
	}
	pairs := make(map[string]string, len(args))
	for _, arg := range args {
		k, v, ok := strings.Cut(arg, "=")
		if !ok || v == "" || pairs[k] != "" {
			return p, errFRPPeerUsage
		}
		switch k {
		case "--role", "--binary", "--sha256", "--control-ip", "--control-port", "--relay-port", "--relay-ports", "--target-port", "--credentials", "--mode", "--visitor-port", "--link-health", "--stun-port", "--status-dir", "--probe-sha256":
			pairs[k] = v
		default:
			return p, errFRPPeerUsage
		}
	}
	switch pairs["--link-health"] {
	case "", "fast":
	case "standard":
		p.standardLink = true
	default:
		return p, errFRPPeerUsage
	}
	p.role, p.mode = pairs["--role"], pairs["--mode"]
	if p.mode == "" {
		p.mode = "tcp"
	}
	if (p.mode != "tcp" && p.mode != "stcp" && p.mode != "xtcp-local") ||
		(p.role != "relay" && p.role != "connector" && !(p.role == "visitor" && p.privateVisitor())) {
		return p, errFRPPeerUsage
	}
	p.binary, p.digest, p.credentials = pairs["--binary"], pairs["--sha256"], pairs["--credentials"]
	absolutePath := func(v string) bool {
		return filepath.IsAbs(v) && filepath.Clean(v) == v && len(v) <= 4096 && !strings.ContainsAny(v, "\x00\r\n")
	}
	if !absolutePath(p.binary) || !absolutePath(p.credentials) || !frpLocalDigest.MatchString(p.digest) {
		return p, errFRPPeerUsage
	}
	p.statusDir, p.probeSHA = pairs["--status-dir"], pairs["--probe-sha256"]
	if (p.statusDir != "" && (p.mode != "stcp" || !absolutePath(p.statusDir) || p.statusDir == p.credentials)) ||
		(p.probeSHA != "" && (p.statusDir == "" || p.role != "visitor" || !frpLocalDigest.MatchString(p.probeSHA))) {
		return p, errFRPPeerUsage
	}
	var err error
	p.ip, err = netip.ParseAddr(pairs["--control-ip"])
	if err != nil || !p.ip.Is4() || (!p.ip.IsPrivate() && !p.ip.IsLoopback()) ||
		(p.mode == "xtcp-local" && p.ip.String() != "127.0.0.1") {
		return p, errFRPPeerUsage
	}
	multiple := pairs["--relay-ports"]
	if multiple != "" && (p.role != "relay" || p.mode != "tcp" || p.ip.String() != "127.0.0.1" || len(multiple) > 47) {
		return p, errFRPPeerUsage
	}
	used := make(map[int]bool, 3)
	for _, pair := range []struct {
		name     string
		output   *int
		required bool
	}{
		{"--control-port", &p.control, true},
		{"--relay-port", &p.relay, p.mode == "tcp" && multiple == ""},
		{"--target-port", &p.target, p.role == "connector"},
		{"--visitor-port", &p.visitor, p.role == "visitor"},
		{"--stun-port", &p.stun, p.mode == "xtcp-local" && p.role != "relay"},
	} {
		v := pairs[pair.name]
		if !pair.required {
			if v != "" {
				return p, errFRPPeerUsage
			}
			continue
		}
		n, e := strconv.Atoi(v)
		if e != nil || n < 1024 || n > 65535 || strconv.Itoa(n) != v || used[n] {
			return p, errFRPPeerUsage
		}
		used[n] = true
		*pair.output = n
	}
	if multiple != "" {
		ports := strings.Split(multiple, ",")
		if len(ports) < 2 || len(ports) > 8 {
			return p, errFRPPeerUsage
		}
		for _, raw := range ports {
			n, e := strconv.Atoi(raw)
			if e != nil || n < 1024 || n > 65535 || strconv.Itoa(n) != raw || used[n] {
				return p, errFRPPeerUsage
			}
			used[n] = true
			p.relayPorts = append(p.relayPorts, n)
		}
	}
	return p, nil
}

// Named TLS routing is an explicit mode of the owned STCP client. The
// dial address stays literal loopback; this DNS name never performs a lookup.
func bindNamedFRPClientName(peer *frpPeer, name string) error {
	if name == "" {
		return nil
	}
	if peer.mode != "stcp" || (peer.role != "visitor" && peer.role != "connector") ||
		peer.ip.String() != "127.0.0.1" || !frpingress.ValidRouteHost(name) {
		return errFRPPeerUsage
	}
	peer.namedTLSHost = name
	return nil
}

func (p frpPeer) privateVisitor() bool { return p.mode == "stcp" || p.mode == "xtcp-local" }

const frpPeerCommon = `auth.method = "token"
auth.tokenSource.type = "file"
auth.tokenSource.file.path = "token"
auth.additionalScopes = ["HeartBeats", "NewWorkConns"]
transport.tls.certFile = "role-cert.pem"
transport.tls.keyFile = "role-key.pem"
transport.tls.trustedCaFile = "ca.pem"
log.disablePrintColor = true
`

func frpPeerShared(p frpPeer) string {
	if p.standardLink {
		return frpPeerCommon
	}
	return frpPeerCommon + "transport.tcpMuxKeepaliveInterval = 2\n"
}

func renderFRPPeer(p frpPeer) string {
	if p.role == "relay" {
		ports := p.relayPorts
		if len(ports) == 0 {
			ports = []int{p.relay}
		}
		allowed := make([]string, 0, len(ports))
		for _, port := range ports {
			allowed = append(allowed, fmt.Sprintf("{ single = %d }", port))
		}
		return fmt.Sprintf(`bindAddr = "%s"
bindPort = %d
proxyBindAddr = "127.0.0.1"
allowPorts = [%s]
maxPortsPerClient = 1
transport.tls.force = true
`, p.ip, p.control, strings.Join(allowed, ", ")) + frpPeerShared(p)
	}
	name := p.service
	if name == "" {
		name = "happy-peer-tcp"
	}
	return frpPeerClientHeader(p) + fmt.Sprintf(`
[[proxies]]
name = "%s"
type = "tcp"
localIP = "127.0.0.1"
localPort = %d
remotePort = %d
`, name, p.target, p.relay)
}

func frpPeerClientHeader(p frpPeer) string {
	serverName := p.ip.String()
	extra := ""
	if p.namedTLSHost != "" {
		serverName = p.namedTLSHost
		extra = "transport.tls.disableCustomTLSFirstByte = true\n"
	}
	return fmt.Sprintf(`serverAddr = "%s"
serverPort = %d
loginFailExit = false
transport.tls.enable = true
transport.tls.serverName = "%s"
`, p.ip, p.control, serverName) + extra + frpPeerShared(p)
}

func validateFRPPeerMaterial(p frpPeer, material map[string][]byte, now time.Time) error {
	certBlock, tail := pem.Decode(material["ca.pem"])
	if certBlock == nil || certBlock.Type != "CERTIFICATE" || len(bytes.TrimSpace(tail)) != 0 {
		return errFRPPeerMaterial
	}
	ca, err := x509.ParseCertificate(certBlock.Bytes)
	if err != nil || !ca.IsCA || ca.CheckSignatureFrom(ca) != nil || now.Before(ca.NotBefore) || !now.Before(ca.NotAfter) {
		return errFRPPeerMaterial
	}
	pair, err := tls.X509KeyPair(material["role-cert.pem"], material["role-key.pem"])
	if err != nil || len(pair.Certificate) != 1 || pair.Leaf == nil || pair.Leaf.IsCA {
		return errFRPPeerMaterial
	}
	roots := x509.NewCertPool()
	roots.AddCert(ca)
	opts := x509.VerifyOptions{Roots: roots, CurrentTime: now, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}}
	if p.role == "relay" {
		opts.DNSName = p.ip.String()
		opts.KeyUsages = []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}
	}
	// Require an explicit single role, not an unconstrained leaf or a leaf that
	// can impersonate both ends. Identity verification on remote TLS is additional.
	if len(pair.Leaf.ExtKeyUsage) != 1 || pair.Leaf.ExtKeyUsage[0] != opts.KeyUsages[0] {
		return errFRPPeerMaterial
	}
	if _, err = pair.Leaf.Verify(opts); err != nil {
		return errFRPPeerMaterial
	}
	token := bytes.TrimSuffix(material["token"], []byte("\n"))
	if len(token) != 64 || !frpLocalDigest.Match(token) ||
		(p.privateVisitor() && p.role != "relay" && bytes.Equal(token, bytes.TrimSuffix(material["visitor-secret"], []byte("\n")))) {
		return errFRPPeerMaterial
	}
	return nil
}

func runFRPPeer(ctx context.Context, args []string, out io.Writer) error {
	return runFRPPeerInstalled(ctx, args, out, "")
}

func runFRPPeerInstalled(ctx context.Context, args []string, out io.Writer, installed string) error {
	return runFRPPeerWithRelayGrant(ctx, args, out, installed, "")
}

func runFRPPeerWithRelayGrant(ctx context.Context, args []string, out io.Writer, installed, pinnedSecret string) error {
	return runFRPPeerConfigured(ctx, args, out, installed, pinnedSecret, "", frpNamedGrants{})
}

func runFRPPeerConfigured(ctx context.Context, args []string, out io.Writer, installed, pinnedSecret, service string, grants frpNamedGrants) error {
	return runFRPPeerObserved(ctx, args, out, installed, pinnedSecret, service, grants, nil)
}

func runFRPPeerObserved(ctx context.Context, args []string, out io.Writer, installed, pinnedSecret, service string, grants frpNamedGrants, observe func(context.Context, int)) error {
	return runFRPPeerLifecycle(ctx, args, out, installed, pinnedSecret, service, grants, observe, false, "")
}

func runFRPPeerLifecycle(ctx context.Context, args []string, out io.Writer, installed, pinnedSecret, service string, grants frpNamedGrants, observe func(context.Context, int), managed bool, namedTLSHost string) error {
	if runtime.GOOS != "linux" {
		return errors.New("frp_peer_platform_unavailable")
	}
	peer, err := parseFRPPeer(args)
	if err != nil {
		return err
	}
	if err := bindNamedFRPClientName(&peer, namedTLSHost); err != nil {
		return err
	}
	if pinnedSecret != "" && (installed == "" || peer.role != "relay" || peer.mode != "stcp" || !frpLocalDigest.MatchString(pinnedSecret)) {
		return errFRPPeerMaterial
	}
	if service != "" {
		ordinary := managed && peer.mode == "tcp" && peer.role == "connector" && peer.ip.String() == "127.0.0.1" && validOrdinaryFRPProxyName(service)
		if installed == "" || peer.role == "relay" || (peer.mode != "stcp" && !ordinary) || !validFRPServiceName(service) {
			return errFRPPeerMaterial
		}
		peer.service = service
	}
	if grants != (frpNamedGrants{}) && (installed == "" || peer.role != "relay" || peer.mode != "stcp" || pinnedSecret != "") {
		return errFRPPeerMaterial
	}

	if ctx.Err() != nil {
		if managed {
			return errFRPPeerManagedCanceled
		}
		return nil
	}
	reporter, err := openFRPPeerReporter(peer)
	if err != nil {
		return err
	}
	defer reporter.close()
	endState := "stopped"
	defer func() { reporter.status(endState) }()
	materials, err := core.ReadFRPPeerMaterial(peer.credentials, peer.privateVisitor() && peer.role != "relay")
	if err != nil {
		return errFRPPeerMaterial
	}
	defer func() {
		for _, data := range materials {
			clear(data)
		}
	}()
	if err = validateFRPPeerMaterial(peer, materials, time.Now()); err != nil {
		return err
	}
	watch := newFRPPeerMaterialWatch(peer.credentials, peer.privateVisitor() && peer.role != "relay", materials)
	defer clear(watch.key[:])
	dir, err := os.MkdirTemp("", "happy-private-frp-peer-")
	if err != nil {
		return errors.New("frp_peer_private_runtime_unavailable")
	}
	defer os.RemoveAll(dir)
	exe := installed
	if exe == "" {
		exe = filepath.Join(dir, "frp")
		if err = stageFRPLocalBinary(ctx, peer.binary, peer.digest, exe); err != nil {
			return err
		}
	} else if exe != peer.binary {
		return errors.New("frp_peer_start_failed")
	}
	for name, data := range materials {
		if name == "visitor-secret" {
			continue
		}
		if err = os.WriteFile(filepath.Join(dir, name), data, 0600); err != nil {
			return errors.New("frp_peer_private_runtime_unavailable")
		}
		clear(data)
	}
	config := renderFRPPeer(peer)
	if len(peer.relayPorts) != 0 {
		addr, path, stop, e := openOrdinaryFRPAdmission(peer.control, peer.relayPorts)
		if e != nil {
			return errors.New("frp_peer_ordinary_admission_unavailable")
		}
		defer stop()
		config += renderOrdinaryFRPAdmission(addr, path)
	}
	if peer.privateVisitor() {
		var addr, path string
		if peer.role == "relay" {
			var closeGate func()
			addr, path, closeGate, err = openPrivateFRPAdmissionWithServices(peer.control, peer.mode == "xtcp-local", pinnedSecret, grants)
			if err != nil {
				return errors.New("frp_peer_stcp_admission_unavailable")
			}
			defer closeGate()
		}
		secret := bytes.TrimSuffix(materials["visitor-secret"], []byte("\n"))
		if peer.role != "relay" && !frpLocalDigest.Match(secret) {
			return errFRPPeerMaterial
		}
		if peer.mode == "xtcp-local" {
			config = renderXTCPPeer(peer, string(secret), addr, path)
		} else {
			config = renderSTCPPeer(peer, string(secret), addr, path)
		}
	}
	if err = os.WriteFile(filepath.Join(dir, "peer.toml"), []byte(config), 0600); err != nil {
		return errors.New("frp_peer_private_runtime_unavailable")
	}
	var cmd *exec.Cmd
	if managed {
		// The single Wait owner must also own cancellation. An automatic
		// CommandContext Kill can obscure which event ended this process.
		cmd = exec.Command(exe, "-c", "peer.toml")
	} else {
		cmd = exec.CommandContext(ctx, exe, "-c", "peer.toml")
	}
	cmd.Dir = dir
	cmd.Env = []string{"PATH=/usr/bin:/bin", "LANG=C"}
	if !watch.current() {
		return errFRPPeerMaterialRevoked
	}
	releaseThread := pinFRPPeerChild(cmd)
	defer releaseThread()
	if managed && ctx.Err() != nil {
		return errFRPPeerManagedCanceled
	}
	if err = cmd.Start(); err != nil {
		return errors.New("frp_peer_start_failed")
	}
	msg := fmt.Sprintf("FRP %s process started", peer.role)
	if len(peer.relayPorts) != 0 {
		msg += "; verify a request through each selected relay loopback port"
	} else if peer.mode == "tcp" {
		msg += fmt.Sprintf("; verify a request through the relay loopback port %d", peer.relay)
	} else if peer.role == "visitor" {
		msg += fmt.Sprintf("; verify a request through the visitor loopback port %d", peer.visitor)
	}
	if _, err = fmt.Fprintln(out, msg); err != nil {
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
		return err
	}
	err = waitFRPPeer(ctx, cmd, watch, reporter, observe, managed)
	if errors.Is(err, errFRPPeerMaterialRevoked) {
		endState = "revoked"
	}
	return err
}
