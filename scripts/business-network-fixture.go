//go:build ignore

// Disposable synthetic peer; never included in the product image.
package main

import (
	"bufio"
	"bytes"
	"compress/gzip"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha1"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"golang.org/x/net/dns/dnsmessage"
	"happy.local/happy/internal/testfixture"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/netip"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

func main() {
	if len(os.Args) < 2 {
		panic("mode required")
	}
	switch os.Args[1] {
	case "frontend-material", "frontend-short-material":
		frontendFixtureMaterial()
		return
	case "frontend-idna-alias", "frontend-upgrade", "frontend-upgrade-drop", "frontend-upgrade-deny", "frontend-upgrade-stopped", "frontend-upgrade-ws-denied", "frontend-upgrade-host-denied", "frontend-upgrade-credentials", "frontend-wss-expiry", "frontend-wss-stop", "frontend-http", "frontend-ws", "frontend-http-denied", "frontend-slow", "frontend-malformed", "frontend-https", "frontend-wss", "frontend-fronting", "frontend-unknown-sni", "frontend-empty-sni":
		frontendFixtureProbe()
		return
	case "stun-peer":
		p, e := testfixture.NewSTUNPeer("udp4")
		must(e)
		defer p.Close()
		must(json.NewEncoder(os.Stdout).Encode(map[string]string{"server": p.Address()}))
		for {
			time.Sleep(time.Hour)
		}
	case "idle":
		for {
			time.Sleep(time.Hour)
		}
	case "serve", "serve-standard", "serve-ipv6":
		serve()
	case "tcp", "udp", "http-cors", "http-response", "http", "count", "admin", "root", "expired-root", "security-count", "ws", "ws-bad-origin", "ws-expiry", "ws-stop":
		if len(os.Args) < 3 {
			panic("literal target required")
		}
		a, e := netip.ParseAddrPort(os.Args[2])
		if e != nil || !a.Addr().IsPrivate() || !a.Addr().Is4() {
			panic("private fixture target only")
		}
		if strings.HasPrefix(os.Args[1], "ws") {
			websocketProbe(a.String(), os.Args[1])
			return
		}
		if os.Args[1] != "tcp" && os.Args[1] != "udp" {
			p := "/fixture"
			switch os.Args[1] {
			case "root":
				p = "/root"
			case "expired-root":
				p = "/expired-root"
			case "security-count":
				p = "/security-count"
			}
			if (os.Args[1] == "http" || os.Args[1] == "http-response" || os.Args[1] == "http-cors") && len(os.Args) > 4 {
				p = os.Args[4]
				if !strings.HasPrefix(p, "/") || strings.HasPrefix(p, "//") {
					panic("fixture absolute path only")
				}
			}
			if os.Args[1] == "count" {
				p = "/counts"
			}
			if os.Args[1] == "admin" {
				p = "/api/auth/mode"
			}
			method := "GET"
			headers := http.Header{}
			if os.Args[1] == "http-cors" {
				if len(os.Args) != 6 {
					panic("fixture request specification required")
				}
				var probe struct {
					Method  string      `json:"method"`
					Headers http.Header `json:"headers"`
				}
				must(json.Unmarshal([]byte(os.Args[5]), &probe))
				method = probe.Method
				headers = probe.Headers
			}
			r, e := http.NewRequest(method, "http://"+a.String()+p, nil)
			must(e)
			r.Header = headers
			if len(os.Args) > 3 {
				r.Host = os.Args[3]
			}
			r.Header.Set("X-Forwarded-For", "10.77.0.4")
			if os.Args[1] == "http-response" || os.Args[1] == "http-cors" {
				r.Header.Set("Accept-Encoding", "gzip")
			}
			c := http.Client{Timeout: time.Second, Transport: &http.Transport{Proxy: nil, DisableCompression: os.Args[1] == "http-response" || os.Args[1] == "http-cors"}}
			res, e := c.Do(r)
			must(e)
			defer res.Body.Close()
			if os.Args[1] != "http-response" && os.Args[1] != "http-cors" && res.StatusCode != 200 {
				panic(res.Status)
			}
			b, e := io.ReadAll(io.LimitReader(res.Body, 8192))
			must(e)
			if os.Args[1] == "http-response" || os.Args[1] == "http-cors" {
				must(json.NewEncoder(os.Stdout).Encode(map[string]any{"status": res.StatusCode, "headers": res.Header, "trailers": res.Trailer, "body": string(b), "bodyBase64": b}))
				return
			}
			fmt.Print(string(b))
			return
		}
		c, e := net.DialTimeout(os.Args[1]+"4", a.String(), time.Second)
		must(e)
		defer c.Close()
		c.SetDeadline(time.Now().Add(700 * time.Millisecond))
		_, e = c.Write([]byte("fixture"))
		must(e)
		b := make([]byte, 7)
		_, e = io.ReadFull(c, b)
		must(e)
		if string(b) != "fixture" {
			panic("bad echo")
		}
		fmt.Print("fixture")
	default:
		panic("unsupported mode")
	}
}
func must(e error) {
	if e != nil {
		fmt.Fprintln(os.Stderr, e)
		os.Exit(1)
	}
}
func serve() {
	addresses, e := net.InterfaceAddrs()
	must(e)
	host, host6 := "", ""
	ipv6Mode := os.Args[1] == "serve-ipv6"
	for _, a := range addresses {
		p, e := netip.ParsePrefix(a.String())
		if e == nil && p.Addr().Is4() && p.Addr().IsPrivate() {
			host = p.Addr().String()
		}
		if e == nil && p.Addr().Is6() && !p.Addr().Is4In6() && netip.MustParsePrefix("fd00::/8").Contains(p.Addr()) {
			host6 = p.Addr().String()
		}
	}
	if ipv6Mode && host6 == "" {
		panic("owned IPv6 namespace unavailable")
	}
	if host == "" {
		panic("no private fixture interface")
	}
	dnsHost := host
	if ipv6Mode {
		dnsHost = host6
	}
	dnsPeer, e := newFixtureBackendDNS(net.JoinHostPort(dnsHost, "19097"), host)
	must(e)
	defer dnsPeer.close()
	dnsPeer.mu.Lock()
	if ipv6Mode {
		dnsPeer.ipv6 = host6
	}
	dnsPeer.mu.Unlock()
	var secure6Count atomic.Int64
	var toggle6 func(bool) error
	var tcp, httpCount, udp, secureCount, secureRequests, corsCount atomic.Int64
	valid, public := fixtureCertificate(false)
	expired, expiredPublic := fixtureCertificate(true)
	secure := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		secureRequests.Add(1)
		if strings.Contains(r.Header.Get("Cookie"), "happy_session") || strings.Contains(r.Header.Get("Cookie"), "happy-login-intent") || r.Header.Get("X-Happy-Session") != "" {
			http.Error(w, "secret leaked", 400)
			return
		}
		if strings.EqualFold(r.Header.Get("Upgrade"), "websocket") {
			websocketEcho(w, r)
			return
		}
		if corsFixture(w, r, &corsCount) {
			return
		}
		if responseHeaderFixture(w, r) {
			return
		}
		if r.URL.Path == "/fixture-headers" {
			json.NewEncoder(w).Encode(map[string]string{"host": r.Host, "for": r.Header.Get("X-Forwarded-For"), "forwardedHost": r.Header.Get("X-Forwarded-Host"), "proto": r.Header.Get("X-Forwarded-Proto"), "realIP": r.Header.Get("X-Real-IP"), "originalURL": r.Header.Get("X-Original-URL"), "forwarded": r.Header.Get("Forwarded")})
			return
		}
		if strings.HasPrefix(r.URL.Path, "/fixture-upgrade/") || strings.HasPrefix(r.URL.Path, "/drop/") {
			io.WriteString(w, r.URL.RequestURI())
			return
		}
		if r.URL.Path != "/fixture" {
			http.NotFound(w, r)
			return
		}
		io.WriteString(w, "fixture")
	})
	tlsPorts := map[string]tls.Certificate{"19093": valid, "19095": expired}
	standard := os.Args[1] == "serve-standard"
	if standard {
		// Observe this disposable namespace only; never change sysctls/caps/UID.
		b, e := os.ReadFile("/proc/sys/net/ipv4/ip_unprivileged_port_start")
		must(e)
		if strings.TrimSpace(string(b)) != "0" {
			panic("fixture standard ports require existing unprivileged-port setting 0")
		}
		tlsPorts["443"] = valid
	}
	startTLS := func(bindHost, port string, cert tls.Certificate) (*http.Server, error) {
		l, e := net.Listen("tcp", net.JoinHostPort(bindHost, port))
		if e != nil {
			return nil, e
		}
		server := &http.Server{Handler: secure, ReadHeaderTimeout: time.Second, ConnState: func(_ net.Conn, state http.ConnState) {
			if state == http.StateNew {
				secureCount.Add(1)
				if bindHost == host6 && host6 != "" {
					secure6Count.Add(1)
				}
			}
		}}
		go func() {
			e := server.Serve(tls.NewListener(l, &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS12}))
			if e != http.ErrServerClosed {
				must(e)
			}
		}()
		return server, nil
	}
	for port, cert := range tlsPorts {
		_, e := startTLS(host, port, cert)
		must(e)
	}
	if ipv6Mode {
		var mutex sync.Mutex
		v6, e := startTLS(host6, "19093", valid)
		must(e)
		toggle6 = func(enabled bool) error {
			mutex.Lock()
			defer mutex.Unlock()
			if !enabled && v6 != nil {
				e := v6.Close()
				v6 = nil
				return e
			}
			if enabled && v6 == nil {
				var e error
				v6, e = startTLS(host6, "19093", valid)
				return e
			}
			return nil
		}
	}

	l, e := net.Listen("tcp4", net.JoinHostPort(host, "19090"))
	must(e)
	go func() {
		for {
			c, e := l.Accept()
			if e != nil {
				return
			}
			tcp.Add(1)
			go func() { defer c.Close(); io.Copy(c, c) }()
		}
	}()
	u, e := net.ListenPacket("udp4", net.JoinHostPort(host, "19092"))
	must(e)
	go func() {
		b := make([]byte, 8192)
		for {
			n, p, e := u.ReadFrom(b)
			if e != nil {
				return
			}
			udp.Add(1)
			u.WriteTo(b[:n], p)
		}
	}()
	h := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/family-count":
			if !ipv6Mode {
				http.NotFound(w, r)
				return
			}
			json.NewEncoder(w).Encode(map[string]int64{"ipv4": secureCount.Load() - secure6Count.Load(), "ipv6": secure6Count.Load()})
			return
		case "/ipv6-target":
			if toggle6 == nil {
				http.NotFound(w, r)
				return
			}
			if e := toggle6(r.URL.Query().Get("enabled") == "1"); e != nil {
				http.Error(w, "owned IPv6 toggle failed", 500)
				return
			}
			io.WriteString(w, "ok")
			return
		case "/backend-dns":
			mode := r.URL.Query().Get("mode")
			if mode != "" && !dnsPeer.configure(mode, r.URL.Query().Get("ip")) {
				http.Error(w, "invalid owned fixture mode", 400)
				return
			}
			dnsPeer.mu.Lock()
			defer dnsPeer.mu.Unlock()
			json.NewEncoder(w).Encode(map[string]any{"mode": dnsPeer.mode, "queries": dnsPeer.queries, "tcpQueries": dnsPeer.tcpQueries})
			return
		case "/cors-count":
			fmt.Fprint(w, corsCount.Load())
			return
		case "/root":
			io.WriteString(w, public)
			return
		case "/expired-root":
			io.WriteString(w, expiredPublic)
			return
		case "/security-count":
			fmt.Fprintf(w, "%d,%d", secureCount.Load(), secureRequests.Load())
			return
		}
		if r.URL.Path == "/counts" {
			fmt.Fprintf(w, "%d,%d,%d", tcp.Load(), httpCount.Load(), udp.Load())
			return
		}
		if corsFixture(w, r, &corsCount) {
			return
		}
		if responseHeaderFixture(w, r) {
			return
		}
		if strings.HasPrefix(r.URL.Path, "/fixture-path/") {
			io.WriteString(w, r.URL.RequestURI())
			return
		}
		if !strings.HasPrefix(r.URL.Path, "/fixture") {
			http.NotFound(w, r)
			return
		}
		io.WriteString(w, "fixture")
	})
	// Metrics use a separate port so counting even an empty HTTP preflight
	// connection cannot be confused with the test driver's own observations.
	go func() { must(http.ListenAndServe(net.JoinHostPort(host, "19094"), h)) }()
	if standard {
		go func() { must(http.ListenAndServe(net.JoinHostPort(host, "80"), h)) }()
	}
	srv := &http.Server{Addr: net.JoinHostPort(host, "19091"), Handler: h, ConnState: func(_ net.Conn, s http.ConnState) {
		if s == http.StateNew {
			httpCount.Add(1)
		}
	}}
	must(srv.ListenAndServe())
}

// All test keys are ephemeral, generated only inside the disposable peer process.
func fixtureCertificate(expired bool) (tls.Certificate, string) {
	key, e := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	must(e)
	end := time.Now().Add(time.Hour)
	if expired {
		end = time.Now().Add(-time.Hour)
	}
	serial, e := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 120))
	must(e)
	cert := &x509.Certificate{SerialNumber: serial, NotBefore: time.Now().Add(-2 * time.Hour), NotAfter: end, DNSNames: []string{"private-fixture.invalid"}, BasicConstraintsValid: true, IsCA: true, KeyUsage: x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	der, e := x509.CreateCertificate(rand.Reader, cert, cert, &key.PublicKey, key)
	must(e)
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}, string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
}
func fixtureAccept(key string) string {
	sum := sha1.Sum([]byte(key + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"))
	return base64.StdEncoding.EncodeToString(sum[:])
}
func websocketEcho(w http.ResponseWriter, r *http.Request) {
	c, b, e := w.(http.Hijacker).Hijack()
	if e != nil {
		return
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(60 * time.Second))
	fmt.Fprintf(b, "HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Accept: %s\r\nSet-Cookie: happy_session=synthetic\r\n\r\n", fixtureAccept(r.Header.Get("Sec-WebSocket-Key")))
	b.Flush()
	for {
		header := make([]byte, 2)
		if _, e = io.ReadFull(b, header); e != nil {
			return
		}
		if header[0] != 0x81 || header[1] != 0x87 {
			return
		}
		mask := make([]byte, 4)
		if _, e = io.ReadFull(b, mask); e != nil {
			return
		}
		payload := make([]byte, 7)
		if _, e = io.ReadFull(b, payload); e != nil {
			return
		}
		for i := range payload {
			payload[i] ^= mask[i%4]
		}
		if string(payload) != "fixture" {
			return
		}
		c.Write(append([]byte{0x81, 7}, payload...))
	}

}
func websocketProbe(address, mode string) {
	c, e := net.DialTimeout("tcp4", address, time.Second)
	must(e)
	websocketProbeStream(c, address, "http://"+address, mode)
}
func websocketProbeStream(c net.Conn, address, origin, mode string) {
	defer c.Close()
	c.SetDeadline(time.Now().Add(7 * time.Second))
	if mode == "ws-stop" || mode == "ws-material-expiry" {
		c.SetDeadline(time.Now().Add(15 * time.Second))
	}
	const key = "dGhlIHNhbXBsZSBub25jZQ=="
	if mode == "ws-bad-origin" {
		origin = "http://wrong.invalid"
	}
	fmt.Fprintf(c, "GET /socket HTTP/1.1\r\nHost: %s\r\nOrigin: %s\r\nConnection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Key: %s\r\nSec-WebSocket-Version: 13\r\nCookie: happy_session=synthetic; happy-login-intent=synthetic\r\nX-Happy-Session: synthetic\r\n\r\n", address, origin, key)
	b := bufio.NewReader(c)
	res, e := http.ReadResponse(b, nil)
	must(e)
	if res.StatusCode != 101 || res.Header.Get("Access-Control-Expose-Headers") != "" || res.Header.Get("X-Demo") != "" || res.Header.Get("Sec-WebSocket-Accept") != fixtureAccept(key) || len(res.Header.Values("Set-Cookie")) != 0 {
		panic("upgrade rejected or management cookie leaked")
	}
	rounds := 1
	if mode == "ws-stop" {
		rounds = 2
	}
	for round := 0; round < rounds; round++ {
		if round == 1 {
			time.Sleep(2200 * time.Millisecond)
		}
		packet := []byte{0x81, 0x87, 1, 2, 3, 4}
		for i, v := range []byte("fixture") {
			packet = append(packet, v^packet[2+i%4])
		}
		_, e = c.Write(packet)
		must(e)
		expected := make([]byte, 9)
		_, e = io.ReadFull(b, expected)
		must(e)
		if string(expected) != string(append([]byte{0x81, 7}, []byte("fixture")...)) {
			panic("bad WS frame")
		}
	}
	if mode == "ws-stop" {
		fmt.Println("ready")
	}
	if mode == "ws-expiry" || mode == "ws-stop" || mode == "ws-material-expiry" {
		start := time.Now()
		_, e = b.ReadByte()
		if e == nil {
			panic("stream remained open")
		}
		if timeout, ok := e.(net.Error); ok && timeout.Timeout() {
			panic("stream timed out rather than closed")
		}
		if mode == "ws-expiry" && time.Since(start) < time.Second {
			panic("stream closed before configured lifetime")
		}
	}

	fmt.Print("fixture")
}

func responseHeaderFixture(w http.ResponseWriter, r *http.Request) bool {
	if r.URL.Path == "/fixture-gzip" {
		var b bytes.Buffer
		z := gzip.NewWriter(&b)
		_, e := z.Write([]byte("exact compressed public payload"))
		must(e)
		must(z.Close())
		w.Header().Set("Content-Encoding", "gzip")
		w.Header().Set("Content-Length", fmt.Sprint(b.Len()))
		w.Write(b.Bytes())
		return true
	}
	if r.URL.Path != "/fixture-response" {
		return false
	}
	w.Header().Add("X-Demo", "old-one")
	w.Header().Add("X-Demo", "old-two")
	w.Header().Add("X-Other", "one")
	w.Header().Add("X-Other", "two")
	w.Header().Set("Trailer", "X-Demo, X-Checksum, Set-Cookie")
	io.WriteString(w, "first-")
	w.(http.Flusher).Flush()
	w.Header().Set("X-Demo", "late")
	w.Header().Set("X-Checksum", "retained")
	w.Header().Add("Set-Cookie", "happy_session=synthetic-forbidden")
	w.Header().Add("Set-Cookie", "ordinary=public")
	io.WriteString(w, "last")
	return true
}

func corsFixture(w http.ResponseWriter, r *http.Request, count *atomic.Int64) bool {
	if r.URL.Path != "/fixture-cors" {
		return false
	}
	count.Add(1)
	w.Header().Set("Access-Control-Allow-Origin", "*")
	w.Header().Set("Access-Control-Allow-Credentials", "true")
	w.Header().Set("Access-Control-Expose-Headers", "*")
	w.Header().Set("X-Public", "dynamic-public")
	w.Header().Set("X-Fixed", "old-upstream")
	w.Header().Set("X-Unlisted", "unlisted")
	w.Header().Set("ETag", `"public-tag"`)
	w.Header().Set("Vary", "Accept-Encoding")
	w.Header().Set("Cache-Control", "public, max-age=60")
	w.Header().Set("Trailer", "Access-Control-Allow-Origin, Access-Control-Allow-Credentials, Access-Control-Expose-Headers, X-Checksum")
	io.WriteString(w, "first-")
	w.(http.Flusher).Flush()
	w.Header().Set("Access-Control-Allow-Origin", "*")
	w.Header().Set("Access-Control-Allow-Credentials", "true")
	w.Header().Set("Access-Control-Expose-Headers", "*")
	w.Header().Set("X-Checksum", "retained")
	io.WriteString(w, "last")
	return true
}

// This explicit CLI-only fixture emits one-hour synthetic material into its
// invoking test's private pipe, never product logs or command arguments.
func frontendFixtureHost(host string) bool {
	switch host {
	case "business.test", "second.test", "xn--fsq.test", "*.xn--fsq.test", "foo.xn--fsq.test", "bar.xn--fsq.test", "api.xn--fsq.test":
		return true
	}
	return false
}
func frontendFixtureMaterial() {
	host := "business.test"
	if len(os.Args) == 3 {
		host = os.Args[2]
	}
	if !frontendFixtureHost(host) {
		panic("fixture domain only")
	}
	key, e := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	must(e)
	serial, e := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 120))
	must(e)
	lifetime := time.Hour
	if os.Args[1] == "frontend-short-material" {
		lifetime = 8 * time.Second
	}
	cert := &x509.Certificate{SerialNumber: serial, NotBefore: time.Now().Add(-time.Minute), NotAfter: time.Now().Add(lifetime), DNSNames: []string{host}, KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	der, e := x509.CreateCertificate(rand.Reader, cert, cert, &key.PublicKey, key)
	must(e)
	raw, e := x509.MarshalPKCS8PrivateKey(key)
	must(e)
	defer clear(raw)
	must(json.NewEncoder(os.Stdout).Encode(map[string]string{"certificatePEM": string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})), "keyPEM": string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: raw}))}))
}
func frontendFixtureProbe() {
	if len(os.Args) != 4 {
		panic("private target and authority required")
	}
	endpoint, e := netip.ParseAddrPort(os.Args[2])
	if e != nil || !endpoint.Addr().IsPrivate() || !endpoint.Addr().Is4() {
		panic("private fixture target only")
	}
	authority := os.Args[3]
	host, port, e := net.SplitHostPort(authority)
	if e != nil || (!frontendFixtureHost(host)) || port != fmt.Sprint(endpoint.Port()) {
		panic("fixture authority mismatch")
	}
	public, e := io.ReadAll(io.LimitReader(os.Stdin, 8193))
	must(e)
	if len(public) > 8192 {
		panic("fixture public root bound")
	}
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(public) {
		panic("fixture root invalid")
	}
	configuration := &tls.Config{RootCAs: roots, ServerName: host, MinVersion: tls.VersionTLS12}
	if strings.HasPrefix(os.Args[1], "frontend-upgrade") {
		frontendUpgradeProbe(endpoint.String(), authority, configuration)
		return
	}
	if os.Args[1] == "frontend-idna-alias" {
		configuration.ServerName = strings.ToUpper(host) + "."
	}
	negativeSNI := os.Args[1] == "frontend-unknown-sni" || os.Args[1] == "frontend-empty-sni"
	if negativeSNI {
		configuration.InsecureSkipVerify = true
		configuration.ServerName = "unknown.test"
		if os.Args[1] == "frontend-empty-sni" {
			configuration.ServerName = ""
		}
	}
	plain := os.Args[1] == "frontend-http" || os.Args[1] == "frontend-ws" || os.Args[1] == "frontend-http-denied" || os.Args[1] == "frontend-slow"
	var slow net.Conn
	if os.Args[1] == "frontend-slow" {
		slow, e = net.DialTimeout("tcp4", endpoint.String(), time.Second)
		must(e)
		defer slow.Close()
	}
	if os.Args[1] == "frontend-malformed" {
		c, e := net.DialTimeout("tcp4", endpoint.String(), time.Second)
		must(e)
		defer c.Close()
		c.SetDeadline(time.Now().Add(3 * time.Second))
		c.Write([]byte{0x16, 'G', 'E', 'T', ' '})
		raw, e := io.ReadAll(c)
		if n, ok := e.(net.Error); ok && n.Timeout() {
			panic("malformed TLS timed out")
		}
		if strings.HasPrefix(string(raw), "HTTP") {
			panic("TLS failure fell back to HTTP")
		}
		fmt.Print("rejected")
		return
	}
	var c net.Conn
	if plain {
		c, e = net.DialTimeout("tcp4", endpoint.String(), 2*time.Second)
	} else {
		c, e = tls.DialWithDialer(&net.Dialer{Timeout: 2 * time.Second}, "tcp4", endpoint.String(), configuration)
	}
	if negativeSNI {
		if e == nil {
			c.Close()
			panic("unknown SNI accepted")
		}
		if !strings.HasPrefix(e.Error(), "remote error: tls:") {
			panic("negative SNI did not receive a TLS alert")
		}
		fmt.Print("rejected")
		return
	}
	must(e)
	if os.Args[1] == "frontend-wss" || os.Args[1] == "frontend-ws" || os.Args[1] == "frontend-wss-expiry" || os.Args[1] == "frontend-wss-stop" {
		scheme := "https://"
		if plain {
			scheme = "http://"
		}
		mode := "ws"
		if os.Args[1] == "frontend-wss-stop" {
			mode = "ws-stop"
		}
		if os.Args[1] == "frontend-wss-expiry" {
			mode = "ws-material-expiry"
		}
		websocketProbeStream(c, authority, scheme+authority, mode)
		return
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(3 * time.Second))
	if os.Args[1] == "frontend-fronting" {
		authority = "second.test:" + port
	}
	if os.Args[1] == "frontend-idna-alias" {
		authority = strings.ToUpper(host) + ".:" + port
	}
	forgedProto := "http"
	if plain {
		forgedProto = "https"
	}
	fmt.Fprintf(c, "GET /fixture HTTP/1.1\r\nHost: %s\r\nConnection: close\r\nX-Forwarded-Proto: %s\r\nX-Happy-Session: synthetic\r\nCookie: happy_session=synthetic\r\n\r\n", authority, forgedProto)
	response, e := http.ReadResponse(bufio.NewReader(c), nil)
	must(e)
	defer response.Body.Close()
	body, e := io.ReadAll(io.LimitReader(response.Body, 8192))
	must(e)
	if os.Args[1] == "frontend-http-denied" {
		if response.StatusCode != 426 {
			panic("unapproved HTTP reached rule")
		}
		fmt.Print("rejected")
		return
	}
	if os.Args[1] == "frontend-fronting" {
		if response.StatusCode != 421 {
			panic("fronted identity reached business rule")
		}
		fmt.Print("rejected")
		return
	}
	if response.StatusCode != 200 || string(body) != "fixture" {
		panic("frontend HTTPS rejected")
	}
	if slow != nil {
		slow.SetReadDeadline(time.Now().Add(6 * time.Second))
		_, e := slow.Read(make([]byte, 1))
		if e == nil {
			panic("slow peer not closed")
		}
		if n, ok := e.(net.Error); ok && n.Timeout() {
			panic("classifier deadline not enforced")
		}
	}
	fmt.Print("fixture")
}

// Owned internal-network same-port redirect, followed only after exact Location validation.
func frontendUpgradeProbe(endpoint, authority string, configuration *tls.Config) {
	mode := os.Args[1]
	uri := "/fixture-upgrade/%E7%91%B6?x=1&x=2&plus=+%2B"
	status := 308
	wanted := "https://" + authority + uri
	headers := "X-Forwarded-Host: evil.invalid\r\nX-Forwarded-Proto: https\r\n"
	host := authority
	switch mode {
	case "frontend-upgrade-drop":
		uri = "/drop/item?synthetic=secret"
		wanted = "https://" + authority + "/drop/item"
	case "frontend-upgrade-deny":
		uri = "/private/item"
		status = 426
	case "frontend-upgrade-stopped":
		uri = "/private/item"
		status = 503
	case "frontend-upgrade-ws-denied":
		status = 426
		headers += "Upgrade: websocket\r\n"
	case "frontend-upgrade-host-denied":
		status = 426
		host = "evil.invalid:18109"
	case "frontend-upgrade-credentials":
		status = 403
		headers += "Authorization: synthetic-denied\r\n"
	}
	c, e := net.DialTimeout("tcp4", endpoint, 2*time.Second)
	must(e)
	defer c.Close()
	c.SetDeadline(time.Now().Add(3 * time.Second))
	fmt.Fprintf(c, "GET %s HTTP/1.1\r\nHost: %s\r\nConnection: close\r\n%s\r\n", uri, host, headers)
	response, e := http.ReadResponse(bufio.NewReader(c), nil)
	must(e)
	body, e := io.ReadAll(io.LimitReader(response.Body, 8192))
	must(e)
	response.Body.Close()
	if response.StatusCode != status {
		panic("unexpected upgrade status")
	}
	if status != 308 {
		if response.Header.Get("Location") != "" {
			panic("denied request redirected")
		}
		fmt.Print("rejected")
		return
	}
	if response.Header.Get("Location") != wanted || response.Header.Get("Cache-Control") != "no-store" || len(body) != 0 {
		panic("unsafe upgrade location/body")
	}
	encrypted, e := tls.DialWithDialer(&net.Dialer{Timeout: 2 * time.Second}, "tcp4", endpoint, configuration)
	must(e)
	defer encrypted.Close()
	encrypted.SetDeadline(time.Now().Add(3 * time.Second))
	// Use only the already-checked same authority; never resolve or follow unapproved domains.
	path := strings.TrimPrefix(wanted, "https://"+authority)
	fmt.Fprintf(encrypted, "GET %s HTTP/1.1\r\nHost: %s\r\nConnection: close\r\n\r\n", path, authority)
	final, e := http.ReadResponse(bufio.NewReader(encrypted), nil)
	must(e)
	data, e := io.ReadAll(io.LimitReader(final.Body, 8192))
	must(e)
	final.Body.Close()
	if final.StatusCode != 200 || string(data) != path {
		panic(fmt.Sprintf("upgrade failed verified HTTPS/path: status=%d", final.StatusCode))
	}
	fmt.Print("fixture")
}

// Private disposable namespace DNS only; excluded from every product build.
type fixtureBackendDNS struct {
	conn                  *net.UDPConn
	tcp                   net.Listener
	tcpDone               chan struct{}
	workers               sync.WaitGroup
	tcpQueries            uint64
	done                  chan struct{}
	mu                    sync.Mutex
	mode, host, alternate string
	ipv6                  string
	queries               uint64
}

func newFixtureBackendDNS(address, host string) (*fixtureBackendDNS, error) {
	a, e := netip.ParseAddr(host)
	if e != nil || !a.Is4() || !(a.IsPrivate() || host == "127.0.0.1") {
		return nil, fmt.Errorf("owned DNS address only")
	}
	ap, e := netip.ParseAddrPort(address)
	if e != nil {
		return nil, e
	}
	if ap.Addr().Is4In6() || ap.Addr().Zone() != "" || !ap.Addr().Is4() && !ap.Addr().Is6() {
		return nil, fmt.Errorf("owned IPv4 DNS only")
	}
	listener, e := net.Listen("tcp", ap.String())
	if e != nil {
		return nil, e
	}
	endpoint, _ := net.ResolveUDPAddr("udp", listener.Addr().String())
	c, e := net.ListenUDP("udp", endpoint)
	if e != nil {
		listener.Close()
		return nil, e
	}
	p := &fixtureBackendDNS{tcp: listener, tcpDone: make(chan struct{}), conn: c, done: make(chan struct{}), host: host, mode: "safe"}
	go p.serve()
	go p.serveTCP()
	return p, nil
}
func (p *fixtureBackendDNS) configure(mode, alternate string) bool {
	switch mode {
	case "safe", "mixed", "nxdomain", "timeout", "outside", "ttl1", "short-negative", "cname-tcp", "cname-inline", "cname-follow", "cname-changed", "cname-loop", "cname-short-negative", "ipv6-only":
	case "ipv6-alternate":
		a, e := netip.ParseAddr(alternate)
		if e != nil || !a.Is6() || a.Is4In6() || !netip.MustParsePrefix("fd00::/8").Contains(a) || a.String() != alternate {
			return false
		}
	case "alternate":
		a, e := netip.ParseAddr(alternate)
		if e != nil || !a.Is4() || !a.IsPrivate() || a.String() != alternate {
			return false
		}
	default:
		return false
	}
	p.mu.Lock()
	p.mode = mode
	p.alternate = alternate
	p.mu.Unlock()
	return true
}
func (p *fixtureBackendDNS) close() {
	p.conn.Close()
	p.tcp.Close()
	<-p.done
	<-p.tcpDone
	p.workers.Wait()
}
func (p *fixtureBackendDNS) serveTCP() {
	defer close(p.tcpDone)
	for {
		c, e := p.tcp.Accept()
		if e != nil {
			return
		}
		p.workers.Add(1)
		go func() {
			defer p.workers.Done()
			defer c.Close()
			c.SetDeadline(time.Now().Add(time.Second))
			var size [2]byte
			if _, e := io.ReadFull(c, size[:]); e != nil {
				return
			}
			n := int(binary.BigEndian.Uint16(size[:]))
			if n < 12 || n > 4096 {
				return
			}
			raw := make([]byte, n)
			if _, e := io.ReadFull(c, raw); e != nil {
				return
			}
			answer := p.reply(raw, true)
			if answer == nil {
				return
			}
			binary.BigEndian.PutUint16(size[:], uint16(len(answer)))
			c.Write(size[:])
			c.Write(answer)
		}()
	}
}
func (p *fixtureBackendDNS) serve() {
	defer close(p.done)
	buf := make([]byte, 4097)
	for {
		n, peer, e := p.conn.ReadFromUDP(buf)
		if e != nil {
			return
		}
		if n > 4096 {
			continue
		}
		if answer := p.reply(buf[:n], false); answer != nil {
			p.conn.WriteToUDP(answer, peer)
		}
	}
}

func (p *fixtureBackendDNS) reply(raw []byte, tcp bool) []byte {
	var parser dnsmessage.Parser
	header, e := parser.Start(raw)
	if e != nil || header.Response || header.OpCode != 0 {
		return nil
	}
	q, e := parser.Question()
	if e != nil || (q.Name.String() != "private-fixture.invalid." && q.Name.String() != "edge.private-fixture.invalid." && q.Name.String() != "changed.private-fixture.invalid.") || q.Class != dnsmessage.ClassINET || (q.Type != dnsmessage.TypeA && q.Type != dnsmessage.TypeAAAA) {
		return nil
	}
	if _, e = parser.Question(); e != dnsmessage.ErrSectionDone {
		return nil
	}
	p.mu.Lock()
	mode, host, alternate, host6 := p.mode, p.host, p.alternate, p.ipv6
	p.queries++
	if tcp {
		p.tcpQueries++
	}
	p.mu.Unlock()
	if mode == "timeout" {
		return nil
	}
	r := dnsmessage.Message{Header: dnsmessage.Header{ID: header.ID, Response: true, RecursionAvailable: true}, Questions: []dnsmessage.Question{q}}
	if mode == "cname-tcp" && !tcp {
		r.Truncated = true
		answer, _ := r.Pack()
		return answer
	}
	aliasMode := strings.HasPrefix(mode, "cname-")
	terminal := q.Name
	if aliasMode && q.Name.String() == "private-fixture.invalid." {
		alias := "edge.private-fixture.invalid."
		if mode == "cname-changed" {
			alias = "changed.private-fixture.invalid."
		}
		if mode == "cname-loop" {
			alias = "private-fixture.invalid."
		}
		terminal = dnsmessage.MustNewName(alias)
		r.Answers = append(r.Answers, dnsmessage.Resource{Header: dnsmessage.ResourceHeader{Name: q.Name, Class: dnsmessage.ClassINET, TTL: 2}, Body: &dnsmessage.CNAMEResource{CNAME: terminal}})
		if mode == "cname-follow" {
			answer, _ := r.Pack()
			return answer
		}
	}
	hasAddress := false
	if mode == "nxdomain" {
		r.RCode = dnsmessage.RCodeNameError
	} else {
		ttl := uint32(2)
		if mode == "ttl1" {
			ttl = 1
		}
		if mode == "short-negative" || mode == "cname-short-negative" {
			ttl = 60
		}
		h := dnsmessage.ResourceHeader{Name: terminal, Class: dnsmessage.ClassINET, TTL: ttl}
		if q.Type == dnsmessage.TypeA && mode != "ipv6-only" {
			if mode == "alternate" {
				host = alternate
			}
			if mode == "outside" {
				host = "127.0.0.1"
			}
			ip := netip.MustParseAddr(host).As4()
			r.Answers = append(r.Answers, dnsmessage.Resource{Header: h, Body: &dnsmessage.AResource{A: ip}})
			hasAddress = true
		} else if q.Type == dnsmessage.TypeAAAA && host6 != "" {
			if mode == "ipv6-alternate" {
				host6 = alternate
			}
			if mode == "mixed" {
				host6 = "::ffff:127.0.0.1"
			}
			if mode == "cname-short-negative" {
				h.TTL = 1
			}
			r.Answers = append(r.Answers, dnsmessage.Resource{Header: h, Body: &dnsmessage.AAAAResource{AAAA: netip.MustParseAddr(host6).As16()}})
			hasAddress = true
		} else if q.Type == dnsmessage.TypeAAAA && mode == "mixed" {
			r.Answers = []dnsmessage.Resource{{Header: h, Body: &dnsmessage.AAAAResource{AAAA: netip.MustParseAddr("::1").As16()}}}
			hasAddress = true
		}
	}
	if !hasAddress && mode != "nxdomain" {
		ttl := uint32(2)
		if mode == "ttl1" {
			ttl = 1
		}
		minimum := ttl
		if mode == "short-negative" || mode == "cname-short-negative" {
			ttl = 60
			minimum = 1
		}
		r.Authorities = []dnsmessage.Resource{{Header: dnsmessage.ResourceHeader{Name: terminal, Class: dnsmessage.ClassINET, TTL: ttl}, Body: &dnsmessage.SOAResource{NS: dnsmessage.MustNewName("ns.private-fixture.invalid."), MBox: dnsmessage.MustNewName("hostmaster.private-fixture.invalid."), Serial: 1, Refresh: 60, Retry: 60, Expire: 300, MinTTL: minimum}}}
	}
	answer, e := r.Pack()
	if e != nil {
		return nil
	}
	return answer
}
