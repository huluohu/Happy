//go:build linux

package core

import (
	"bufio"
	"context"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"strings"
	"sync"
	"testing"
	"time"
)

const mappedACMEConsumerDirectory = "HAPPY_TEST_ACME_MAPPED_CONSUMER_DIR"

// This child is an independent TLS consumer for the owned integration test,
// not a product listener or a grant to read a producer's private state.
func TestNativeACMEMapIndependentConsumerHelper(t *testing.T) {
	dir := os.Getenv(mappedACMEConsumerDirectory)
	if dir == "" {
		t.Skip("consumer subprocess only")
	}
	root, err := openLocalPrivateInputRoot(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()
	const host = "owned.test"
	var last *tls.Certificate
	var mu sync.Mutex
	cert := func(hello *tls.ClientHelloInfo) (*tls.Certificate, error) {
		if hello.ServerName != host {
			return nil, fmt.Errorf("unrecognized mapped fixture hostname")
		}
		mu.Lock()
		defer mu.Unlock()
		// Read a single manifest and use its immutable generation for both opens.
		raw, err := localRead(root, "current.json", 512)
		var row nativeACMEMapIndex
		if err == nil && strictObject(raw, map[string]bool{
			"version": true, "host": true, "leafSHA256": true, "pair": true,
		}, &row) == nil && row.Version == 1 && row.Host == host &&
			frontendHex(row.Leaf, 32) && row.Pair == "pair-"+row.Leaf {
			info, statErr := root.Lstat(row.Pair)
			if statErr == nil && info.IsDir() && info.Mode().Perm() == 0700 {
				uid, ok := localOwner(info)
				if ok && uid == uint64(os.Geteuid()) {
					public, ce := localRead(root, row.Pair+"/fullchain.pem", 96<<10)
					private, ke := localRead(root, row.Pair+"/privkey.pem", 16<<10)
					if ce == nil && ke == nil {
						pair, pe := tls.X509KeyPair(public, private)
						if pe == nil && certificateHash(pair.Certificate[0]) == row.Leaf {
							x, xe := x509.ParseCertificate(pair.Certificate[0])
							if xe == nil && x.VerifyHostname(host) == nil {
								last = &pair
							}
						}
					}
					clear(private)
				}
			}
		}
		if last == nil {
			return nil, fmt.Errorf("no verified published certificate")
		}
		return last, nil
	}
	listener, err := tls.Listen("tcp4", "127.0.0.1:0", &tls.Config{
		MinVersion: tls.VersionTLS12, GetCertificate: cert, SessionTicketsDisabled: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	fmt.Println(listener.Addr())
	server := &http.Server{
		ReadHeaderTimeout: time.Second,
		WriteTimeout:      time.Second,
		Handler: http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
			if req.Method != http.MethodGet || req.Host != host || req.URL.Path != "/mapped-witness" {
				http.NotFound(w, req)
				return
			}
			_, _ = io.WriteString(w, "owned mapped listener")
		}),
	}
	t.Fatal(server.Serve(listener))
}

func startMappedACMEConsumer(t *testing.T, ctx context.Context, dir string, roots *x509.CertPool) func() string {
	t.Helper()
	binary, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	child := exec.CommandContext(ctx, binary, "-test.run=^TestNativeACMEMapIndependentConsumerHelper$")
	child.Env = append(os.Environ(), mappedACMEConsumerDirectory+"="+dir)
	stdout, err := child.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err = child.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = child.Process.Kill(); _ = child.Wait() })
	ready := make(chan string, 1)
	go func() {
		text, _ := bufio.NewReader(stdout).ReadString('\n')
		ready <- strings.TrimSpace(text)
	}()
	var address string
	select {
	case address = <-ready:
	case <-time.After(3 * time.Second):
		t.Fatal("independent mapped TLS consumer did not announce a listener")
	}
	host, _, err := net.SplitHostPort(address)
	if err != nil || host != "127.0.0.1" {
		t.Fatal("independent mapped TLS consumer did not open loopback", err)
	}
	return func() string {
		transport := &http.Transport{
			DisableKeepAlives: true,
			DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
				return (&net.Dialer{Timeout: 400 * time.Millisecond}).DialContext(ctx, "tcp4", address)
			},
			TLSClientConfig: &tls.Config{
				MinVersion: tls.VersionTLS12, RootCAs: roots, ServerName: "owned.test",
			},
		}
		defer transport.CloseIdleConnections()
		client := &http.Client{Transport: transport, Timeout: time.Second}
		response, err := client.Get("https://owned.test/mapped-witness")
		if err != nil {
			return ""
		}
		defer response.Body.Close()
		body, err := io.ReadAll(io.LimitReader(response.Body, 64))
		state := response.TLS
		if err != nil || response.StatusCode != http.StatusOK || string(body) != "owned mapped listener" ||
			state == nil || state.DidResume || len(state.VerifiedChains) == 0 || len(state.PeerCertificates) == 0 {
			return ""
		}
		return certificateHash(state.PeerCertificates[0].Raw)
	}
}
