package davsource

import (
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestPrivateLANTransportBindsLiteralAddressAndPinnedTrust(t *testing.T) {
	owned := httptest.NewTLSServer(http.NotFoundHandler())
	defer owned.Close()
	raw := "https://192.168.12.36:18443/archives/"
	selection, transport, err := nativeTransport(t.Context(), raw, owned.Certificate(), true)
	if err != nil {
		t.Fatal(err)
	}
	defer transport.CloseIdleConnections()
	if selection.String() != raw || transport.TLSClientConfig.ServerName != "192.168.12.36" ||
		transport.TLSClientConfig.InsecureSkipVerify || transport.Proxy != nil || !transport.DisableKeepAlives {
		t.Fatal("transport did not pin the exact private endpoint")
	}
	if _, e := transport.DialContext(t.Context(), "tcp", "192.168.12.37:18443"); e != ErrInput {
		t.Fatal("transport did not reject a different requested authority before dialing")
	}
	if e := owned.Certificate().VerifyHostname(transport.TLSClientConfig.ServerName); e == nil {
		t.Fatal("a loopback-only certificate should not authenticate a private peer")
	}
	if err = ValidateLoopback(raw, owned.Certificate(), "16666"); err == nil {
		t.Fatal("the existing unregistered loopback contract accepted a private peer")
	}
}

func TestPrivateWebDAVAdmitsStandardHTTPSWithoutRelaxingOtherPorts(t *testing.T) {
	owned := httptest.NewTLSServer(http.NotFoundHandler())
	defer owned.Close()
	const endpoint = "https://192.168.12.36:443/archives/"
	parsed, tr, err := nativeTransport(t.Context(), endpoint, owned.Certificate(), true)
	if err != nil {
		t.Fatalf("documented private HTTPS port 443 should be available: %v", err)
	}
	defer tr.CloseIdleConnections()
	if parsed.String() != endpoint || tr.TLSClientConfig.ServerName != "192.168.12.36" || tr.TLSClientConfig.InsecureSkipVerify {
		t.Fatal("port change relaxed the approved origin")
	}
	if _, e := tr.DialContext(t.Context(), "tcp", "192.168.12.36:444"); e != ErrInput {
		t.Fatal("mismatched TLS destination was not rejected before dial")
	}
	for _, endpoint := range []string{"https://192.168.12.36:80/archives/", "https://127.0.0.1:443/archives/", "https://169.254.169.254:443/archives/", "https://8.8.8.8:443/archives/"} {
		if e := ValidateNative(endpoint, owned.Certificate(), "16666", true); e == nil {
			t.Errorf("private WebDAV allowed an out-of-scope source: %s", endpoint)
		}
	}
}

func TestNamedPrivateWebDAVPinsDNSIdentityAndCredentialsToTheAddress(t *testing.T) {
	owned := httptest.NewTLSServer(http.NotFoundHandler())
	defer owned.Close()
	const endpoint = "https://nas.private.test:443/archive/"
	const ip = "192.168.12.36"
	root := owned.Certificate()
	_, tr, e := nativeTransport(t.Context(), endpoint, root, true, ip)
	if e != nil || tr.TLSClientConfig.ServerName != "nas.private.test" || tr.TLSClientConfig.InsecureSkipVerify || tr.Proxy != nil {
		t.Fatal("named TLS route became a different identity", e)
	}
	defer tr.CloseIdleConnections()
	if _, e = tr.DialContext(t.Context(), "tcp", "nas.private.test:444"); e != ErrInput {
		t.Fatal("different request authority was not rejected before dial")
	}
	if _, e = tr.DialContext(t.Context(), "tcp", ip+":443"); e != ErrInput {
		t.Fatal("named request was allowed to replace the HTTP/TLS authority with the dial IP")
	}
	for _, value := range []string{"127.0.0.1", "::1", "169.254.169.254", "192.168.001.20", "8.8.8.8", "192.168.12.36:443"} {
		if e = ValidateNative(endpoint, root, "16666", true, value); e == nil {
			t.Error("unapproved address", value)
		}
	}
	for _, url := range []string{"https://internal.localhost:443/archive/", "https://192.168.12.36:443/archive/", "https://nas:443/archive/"} {
		if e = ValidateNative(url, root, "16666", true, ip); e == nil {
			t.Error("invalid named authority", url)
		}
	}
	if e = ValidateNative(endpoint, root, "443", true, ip); e == nil {
		t.Fatal("management port exclusion is unchanged")
	}
	credentials, e := NewNativeCredentials(endpoint, "owned-reader", "owned-placeholder", root, true, ip)
	if e != nil {
		t.Fatal(e)
	}
	req, _ := http.NewRequest(http.MethodGet, endpoint, nil)
	if e = credentials.bind(req, endpoint, root, true, "192.168.12.37"); e == nil || req.Header.Get("Authorization") != "" {
		t.Fatal("private credential could be replayed under a new pin")
	}
	if e = credentials.bind(req, endpoint, root, true, ip); e != nil || req.Header.Get("Authorization") == "" {
		t.Fatal("same source lost its bound credential", e)
	}
}
