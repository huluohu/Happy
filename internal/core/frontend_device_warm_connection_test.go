package core

import (
	"bufio"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"fmt"
	"io"
	"net"
	"net/http"
	"slices"
	"testing"
	"time"

	pkcs12 "software.sslmate.com/src/go-pkcs12"
)

// Replacement and revocation apply on the next request even if the client
// keeps using an already authenticated HTTPS connection.
func TestFrontendDeviceRetirementRechecksAlreadyOpenHTTPSConnections(t *testing.T) {
	g, owner, route, serverCertificates, _, draft := frontendSNISetupWithSecond(t, true)
	plan, err := g.PreviewFrontendTLS(owner, draft)
	if err != nil {
		t.Fatal(err)
	}
	if job, err := g.ExecuteFrontendTLS(owner, plan.ID, NewID()); err != nil || job.Status != "succeeded" {
		t.Fatal(job, err)
	}
	var revision uint64
	apply := func(cmd FrontendDeviceCommand) FrontendDeviceReply {
		t.Helper()
		cmd.Revision, cmd.Confirm = &revision, true
		out, err := g.SetFrontendDeviceGate(owner, cmd)
		if err != nil {
			t.Fatalf("%s: %v", cmd.Action, err)
		}
		revision = out.State.Revision
		return out
	}
	const packagePassword = "Owned test credential package passphrase"
	decodeCredential := func(result FrontendDeviceReply) (string, tls.Certificate) {
		t.Helper()
		raw, err := base64.StdEncoding.DecodeString(result.PFX)
		if err != nil {
			t.Fatal(err)
		}
		defer clear(raw)
		key, leaf, _, err := pkcs12.DecodeChain(raw, packagePassword)
		if err != nil {
			t.Fatal(err)
		}
		id := certificateHash(leaf.Raw)
		if !slices.ContainsFunc(result.State.Devices, func(device FrontendDeviceInfo) bool {
			return device.ID == id && !device.Revoked
		}) {
			t.Fatal("export does not match an active registered leaf")
		}
		return id, tls.Certificate{Certificate: [][]byte{leaf.Raw}, PrivateKey: key}
	}
	issue := func(label string) (string, tls.Certificate) {
		t.Helper()
		return decodeCredential(apply(FrontendDeviceCommand{Action: "issue", Label: label, Password: packagePassword}))
	}
	retiringID, retiringCert := issue("Retiring laptop")
	siblingID, siblingCert := issue("Sibling laptop")
	apply(FrontendDeviceCommand{Action: "save-site", Host: "business.test", Listen: route.Listen, DeviceIDs: []string{retiringID, siblingID}})

	roots := x509.NewCertPool()
	for _, cert := range serverCertificates {
		if !roots.AppendCertsFromPEM(cert) {
			t.Fatal("could not trust fixture server certificate")
		}
	}
	open := func(host string, certificates ...tls.Certificate) func(int, string) {
		t.Helper()
		conn, err := tls.DialWithDialer(&net.Dialer{Timeout: 2 * time.Second}, "tcp", route.Listen, &tls.Config{
			ServerName: host, RootCAs: roots, MinVersion: tls.VersionTLS12, Certificates: certificates,
		})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = conn.Close() })
		reader := bufio.NewReader(conn)
		_, port, err := net.SplitHostPort(route.Listen)
		if err != nil {
			t.Fatal(err)
		}
		authority := net.JoinHostPort(host, port)
		return func(wantStatus int, wantBody string) {
			t.Helper()
			if err := conn.SetDeadline(time.Now().Add(2 * time.Second)); err != nil {
				t.Fatal(err)
			}
			if _, err := fmt.Fprintf(conn, "GET / HTTP/1.1\r\nHost: %s\r\n\r\n", authority); err != nil {
				t.Fatal(err)
			}
			res, err := http.ReadResponse(reader, &http.Request{Method: http.MethodGet})
			if err != nil {
				t.Fatal(err)
			}
			body, err := io.ReadAll(io.LimitReader(res.Body, 256))
			res.Body.Close()
			if err != nil || res.StatusCode != wantStatus || string(body) != wantBody {
				t.Fatalf("%s: status = %d, body = %q, err = %v; want %d %q", host, res.StatusCode, body, err, wantStatus, wantBody)
			}
		}
	}
	retiring := open("business.test", retiringCert)
	sibling := open("business.test", siblingCert)
	neighbor := open("second.test")
	for _, request := range []func(int, string){retiring, sibling, neighbor} {
		request(http.StatusOK, "owned-upstream")
	}
	rotated := apply(FrontendDeviceCommand{Action: "reissue", ID: retiringID, Password: packagePassword})
	replacementID, replacementCert := decodeCredential(rotated)
	readback, err := g.ReadFrontendDeviceGate(owner)
	if err != nil || readback.Revision != rotated.State.Revision || replacementID == retiringID ||
		len(readback.Devices) != 2 || readback.Devices[0].ID != replacementID || readback.Devices[0].Label != "Retiring laptop" ||
		readback.Devices[1].ID != siblingID || len(readback.Sites) != 1 || readback.Sites[0].Host != "business.test" ||
		readback.Sites[0].Listen != route.Listen || !slices.Equal(readback.Sites[0].DeviceIDs, []string{replacementID, siblingID}) {
		t.Fatal("readback did not show exactly the chosen credential and site membership replaced", err)
	}

	// The first request after reissue uses the same TLS connection. Closing it
	// or merely rejecting a fresh handshake would not satisfy this assertion.
	retiring(http.StatusForbidden, "device_certificate_required\n")
	sibling(http.StatusOK, "owned-upstream")
	neighbor(http.StatusOK, "owned-upstream")
	replacement := open("business.test", replacementCert)
	replacement(http.StatusOK, "owned-upstream")

	apply(FrontendDeviceCommand{Action: "revoke", ID: replacementID})
	replacement(http.StatusForbidden, "device_certificate_required\n")
	sibling(http.StatusOK, "owned-upstream")
	neighbor(http.StatusOK, "owned-upstream")
}
