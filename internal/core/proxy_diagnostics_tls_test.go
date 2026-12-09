package core

import (
	"io"
	"net"
	"net/http"
	"strings"
	"testing"
	"time"
)

// A backend can be replaced with a plaintext service after its HTTPS
// configuration was approved. Keep the operator's diagnostic actionable.
func TestHTTPSUpstreamPlaintextReplacementReportsTLSFailure(t *testing.T) {
	upstream, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer upstream.Close()
	upDone := make(chan error, 1)
	go func() {
		conn, err := upstream.Accept()
		if err == nil {
			defer conn.Close()
			_ = conn.SetDeadline(time.Now().Add(time.Second))
			var record [5]byte
			_, err = io.ReadFull(conn, record[:])
			if err == nil && record[0] == 0x16 {
				_, err = io.WriteString(conn, "HTTP/1.1 503 Only Plain HTTP Here\r\nContent-Length: 0\r\n\r\n")
			}
		}
		upDone <- err
	}()
	trust := tlsFixture(t, false)
	s := Spec{Kind: "http", Name: "replaced-tls-upstream", Listen: freeAddress(t), Target: upstream.Addr().String(), Enabled: true, UpstreamScheme: "https", TLSRootPEM: rootPEM(trust)}
	f, err := newForward(s, make(chan struct{}, 128))
	if err != nil {
		t.Fatal(err)
	}
	defer f.close()
	f.start()
	c := &http.Client{Transport: &http.Transport{Proxy: nil}, Timeout: 2 * time.Second}
	defer c.CloseIdleConnections()
	r, err := c.Get("http://" + s.Listen + "/")
	if err != nil {
		t.Fatal(err)
	}
	body, err := io.ReadAll(r.Body)
	r.Body.Close()
	if err != nil {
		t.Fatal(err)
	}
	select {
	case err := <-upDone:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(time.Second):
		t.Fatal("plain upstream did not see the local TLS handshake")
	}
	d := f.httpDiagnostics()
	if r.StatusCode != http.StatusBadGateway || strings.TrimSpace(string(body)) != "upstream_tls_failed" ||
		d.Code != "upstream_tls_failed" || d.Failures != 1 || d.Responses != 0 {
		t.Fatalf("bad upstream protocol was not distinguished: status=%d body=%q diagnostic=%+v", r.StatusCode, body, d)
	}
}
