package main

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"
)

const frpLocalCommand = "frp-local"
const frpLocalAddress = "127.0.0.1"
const frpLocalMaxBinary = 64 << 20

var frpLocalDigest = regexp.MustCompile(`^[0-9a-f]{64}$`)

type frpLocalSpec struct {
	frps, frpsDigest, frpc, frpcDigest, mode string
	control, relay, target                   int
	fastLink                                 bool
}

func (s frpLocalSpec) hasVisitor() bool {
	return s.mode == "stcp" || s.mode == "sudp"
}

func parseFRPLocal(args []string) (frpLocalSpec, error) {
	bad := func() (frpLocalSpec, error) { return frpLocalSpec{}, errors.New("frp_local_usage") }
	if len(args) < 7 || len(args) > 9 {
		return bad()
	}
	v := make(map[string]string, 8)
	for _, arg := range args {
		key, value, ok := strings.Cut(arg, "=")
		if !ok || value == "" || v[key] != "" {
			return bad()
		}
		switch key {
		case "--frps-binary", "--frps-sha256", "--frpc-binary", "--frpc-sha256", "--control-port", "--relay-port", "--target-port", "--mode", "--link-health":
			v[key] = value
		default:
			return bad()
		}
	}
	s := frpLocalSpec{frps: v["--frps-binary"], frpsDigest: v["--frps-sha256"], frpc: v["--frpc-binary"], frpcDigest: v["--frpc-sha256"]}
	if profile := v["--link-health"]; profile != "" {
		if profile != "fast" {
			return bad()
		}
		s.fastLink = true
	}
	s.mode = v["--mode"]
	if s.mode == "" {
		s.mode = "tcp"
	}
	if s.mode != "tcp" && s.mode != "stcp" && s.mode != "udp" && s.mode != "sudp" {
		return bad()
	}
	validPath := func(p string) bool {
		return filepath.IsAbs(p) && filepath.Clean(p) == p && len(p) <= 4096 && !strings.ContainsAny(p, "\x00\r\n")
	}
	if !validPath(s.frps) || !validPath(s.frpc) || s.frps == s.frpc || !frpLocalDigest.MatchString(s.frpsDigest) || !frpLocalDigest.MatchString(s.frpcDigest) || s.frpsDigest == s.frpcDigest {
		return bad()
	}
	for key, out := range map[string]*int{"--control-port": &s.control, "--relay-port": &s.relay, "--target-port": &s.target} {
		p, e := strconv.Atoi(v[key])
		if e != nil || p < 1024 || p > 65535 || strconv.Itoa(p) != v[key] {
			return bad()
		}
		*out = p
	}
	if s.control == s.relay || s.control == s.target || s.relay == s.target {
		return bad()
	}
	return s, nil
}

// The digest is checked against the exact private executable snapshot. No PATH
// lookup or post-hash lookup of the original pathname is used.
func stageFRPLocalBinary(ctx context.Context, source, digest, destination string) error {
	bad := errors.New("frp_local_binary_unavailable")
	ln, err := os.Lstat(source)
	if err != nil || !ln.Mode().IsRegular() || ln.Mode().Perm()&0022 != 0 || ln.Mode().Perm()&0100 == 0 || ln.Size() < 4 || ln.Size() > frpLocalMaxBinary {
		return bad
	}
	in, err := os.Open(source)
	if err != nil {
		return bad
	}
	defer in.Close()
	check, err := in.Stat()
	if err != nil || !os.SameFile(ln, check) {
		return bad
	}
	out, err := os.OpenFile(destination, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0700)
	if err != nil {
		return bad
	}
	defer out.Close()
	h := sha256.New()
	writer := io.MultiWriter(out, h)
	n, err := io.Copy(writer, io.LimitReader(in, frpLocalMaxBinary+1))
	if err != nil || n != ln.Size() || hex.EncodeToString(h.Sum(nil)) != digest || ctx.Err() != nil {
		return bad
	}
	if out.Close() != nil {
		return bad
	}
	return nil
}

func prepareFRPLocalConfig(dir string, s frpLocalSpec) error {
	// A separate one-use CA per run. No caller or ambient credentials, DNS,
	// proxy settings, ambient trust roots, or certificates are admitted.
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return err
	}
	now := time.Now()
	ca := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "Happy temporary FRP loopback authority"},
		NotBefore: now.Add(-time.Minute), NotAfter: now.Add(24 * time.Hour), IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}
	der, err := x509.CreateCertificate(rand.Reader, ca, ca, &priv.PublicKey, priv)
	if err != nil {
		return err
	}
	write := func(name string, data []byte) error { return os.WriteFile(filepath.Join(dir, name), data, 0600) }
	if err = write("ca.crt", pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})); err != nil {
		return err
	}
	roles := []string{"server", "client"}
	if s.hasVisitor() {
		roles = append(roles, "visitor")
	}
	for i, role := range roles {
		key, e := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if e != nil {
			return e
		}
		usage := x509.ExtKeyUsageServerAuth
		if role != "server" {
			usage = x509.ExtKeyUsageClientAuth
		}
		leaf := &x509.Certificate{SerialNumber: big.NewInt(int64(i + 2)), Subject: pkix.Name{CommonName: "Happy local FRP " + role}, DNSNames: []string{"localhost"}, IPAddresses: []net.IP{net.ParseIP(frpLocalAddress)}, NotBefore: ca.NotBefore, NotAfter: ca.NotAfter, KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{usage}}
		crt, e := x509.CreateCertificate(rand.Reader, leaf, ca, &key.PublicKey, priv)
		if e != nil {
			return e
		}
		if e = write(role+".crt", pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: crt})); e != nil {
			return e
		}
		raw, e := x509.MarshalPKCS8PrivateKey(key)
		if e != nil {
			return e
		}
		keyPEM := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: raw})
		clear(raw)
		e = write(role+".key", keyPEM)
		clear(keyPEM)
		if e != nil {
			return e
		}
	}
	var entropy [32]byte
	if _, err = rand.Read(entropy[:]); err != nil {
		return err
	}
	token := make([]byte, hex.EncodedLen(len(entropy)))
	hex.Encode(token, entropy[:])
	clear(entropy[:])
	err = write("token", token)
	clear(token)
	if err != nil {
		return err
	}
	linkTransport := ""
	if s.fastLink {
		// FRP v0.72.0 passes this interval to both ends of the TLS-backed mux.
		// Preserve multiplexing and the default receive/write timeout.
		linkTransport = "transport.tcpMuxKeepaliveInterval = 2\n"
	}
	server := fmt.Sprintf(`bindAddr = "127.0.0.1"
bindPort = %d
proxyBindAddr = "127.0.0.1"
allowPorts = [{ single = %d }]
auth.method = "token"
auth.tokenSource.type = "file"
auth.tokenSource.file.path = "token"
transport.tls.force = true
transport.tls.certFile = "server.crt"
transport.tls.keyFile = "server.key"
transport.tls.trustedCaFile = "ca.crt"
log.disablePrintColor = true
`, s.control, s.relay) + linkTransport
	clientHeader := func(role string) string {
		return fmt.Sprintf(`serverAddr = "127.0.0.1"
serverPort = %d
loginFailExit = true
auth.method = "token"
auth.tokenSource.type = "file"
auth.tokenSource.file.path = "token"
transport.tls.enable = true
transport.tls.certFile = "%s.crt"
transport.tls.keyFile = "%s.key"
transport.tls.trustedCaFile = "ca.crt"
transport.tls.serverName = "localhost"
log.disablePrintColor = true
`, s.control, role, role) + linkTransport
	}
	client := clientHeader("client")
	if !s.hasVisitor() {
		client += fmt.Sprintf(`[[proxies]]
name = "happy-local-%s"
type = "%s"
localIP = "127.0.0.1"
localPort = %d
remotePort = %d
`, s.mode, s.mode, s.target, s.relay)
	} else {
		if _, err := rand.Read(entropy[:]); err != nil {
			return err
		}
		secret := hex.EncodeToString(entropy[:])
		clear(entropy[:])
		client += fmt.Sprintf(`[[proxies]]
name = "happy-local-%s"
type = "%s"
secretKey = "%s"
localIP = "127.0.0.1"
localPort = %d
`, s.mode, s.mode, secret, s.target)
		visitor := clientHeader("visitor") + fmt.Sprintf(`[[visitors]]
name = "happy-local-visitor"
type = "%s"
serverName = "happy-local-%s"
secretKey = "%s"
bindAddr = "127.0.0.1"
bindPort = %d
`, s.mode, s.mode, secret, s.relay)
		if err := write("visitor.toml", []byte(visitor)); err != nil {
			return err
		}
	}
	if err := write("frps.toml", []byte(server)); err != nil {
		return err
	}
	return write("frpc.toml", []byte(client))
}

func runLocalFRP(ctx context.Context, args []string, out io.Writer) error {
	spec, err := parseFRPLocal(args)
	if err != nil {
		return err
	}
	return serveLocalFRP(ctx, spec, out, nil, nil)
}

func serveLocalFRP(ctx context.Context, spec frpLocalSpec, out io.Writer, onLaunched func(), onChild func(string, *os.Process)) error {
	dir, err := os.MkdirTemp("", "happy-private-frp-")
	if err != nil {
		return errors.New("frp_local_runtime_unavailable")
	}
	defer os.RemoveAll(dir)
	for _, b := range []struct{ src, sum, name string }{{spec.frps, spec.frpsDigest, "frps"}, {spec.frpc, spec.frpcDigest, "frpc"}} {
		if err = stageFRPLocalBinary(ctx, b.src, b.sum, filepath.Join(dir, b.name)); err != nil {
			return err
		}
	}
	if prepareFRPLocalConfig(dir, spec) != nil {
		return errors.New("frp_local_runtime_unavailable")
	}
	life, stop := context.WithCancel(ctx)
	var workers sync.WaitGroup
	defer func() { stop(); workers.Wait() }()
	done := make(chan string, 3)
	start := func(role string) error {
		execName := role
		if role == "visitor" {
			execName = "frpc"
		}
		cmd := exec.CommandContext(life, filepath.Join(dir, execName), "-c", role+".toml")
		cmd.Dir = dir
		cmd.Env = []string{"PATH=/usr/bin:/bin", "LANG=C"}
		if err := cmd.Start(); err != nil {
			return errors.New("frp_local_" + role + "_startup_failed")
		}
		workers.Go(func() { _ = cmd.Wait(); done <- role })
		if onChild != nil {
			onChild(role, cmd.Process)
		}
		return nil
	}
	stopped := func(role string) error {
		if ctx.Err() != nil {
			return nil
		}
		return errors.New("frp_local_" + role + "_stopped")
	}
	if err = start("frps"); err != nil {
		return err
	}
	ticker := time.NewTicker(40 * time.Millisecond)
	defer ticker.Stop()
	until := time.NewTimer(5 * time.Second)
	defer until.Stop()
waitControl:
	for {
		select {
		case <-ctx.Done():
			return nil
		case role := <-done:
			return stopped(role)
		case <-until.C:
			return errors.New("frp_local_control_timeout")
		case <-ticker.C:
			d := net.Dialer{Timeout: 100 * time.Millisecond}
			conn, e := d.DialContext(ctx, "tcp4", net.JoinHostPort(frpLocalAddress, strconv.Itoa(spec.control)))
			if e == nil {
				conn.Close()
				break waitControl
			}
		}
	}
	if err = start("frpc"); err != nil {
		return err
	}
	if spec.hasVisitor() {
		if err = start("visitor"); err != nil {
			return err
		}
	}
	if _, err = fmt.Fprintf(out, "FRP child processes started; verify the target through %s:%d\n", frpLocalAddress, spec.relay); err != nil {
		return err
	}
	if onLaunched != nil {
		onLaunched()
	}
	// Restore failed connectors without restarting the local relay
	// supervisor or admitting new binaries, addresses or credentials. A failed
	// control server still tears down the entire session.
	const connectorRestartLimit = 3
	restarts := make(map[string]int, 2)
	for {
		select {
		case <-ctx.Done():
			return nil
		case role := <-done:
			if role == "frps" || ctx.Err() != nil {
				return stopped(role)
			}
			if restarts[role] >= connectorRestartLimit {
				return errors.New("frp_local_" + role + "_restart_limit")
			}
			restarts[role]++
			delay := time.NewTimer(time.Duration(restarts[role]) * 250 * time.Millisecond)
			select {
			case <-ctx.Done():
				delay.Stop()
				return nil
			case <-delay.C:
			}
			if err = start(role); err != nil {
				return err
			}
		}
	}
}
