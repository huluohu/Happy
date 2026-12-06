package core

import (
	"context"
	"crypto/tls"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestAlipanOwnedEgressRefusesBeforeReachableWire(t *testing.T) {
	fixture := func() (*httptest.Server, *atomic.Int32) {
		var hits atomic.Int32
		peer := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			hits.Add(1)
			w.WriteHeader(http.StatusNoContent)
		}))
		t.Cleanup(peer.Close)
		return peer, &hits
	}
	api, apiHits := fixture()
	media, mediaHits := fixture()
	parts, partHits := fixture()
	decoy, decoyHits := fixture()
	const formalShape = "https://openapi.alipan.invalid:443"
	var attempts, rejectedDestinationDials atomic.Int32
	wire := api.Client().Transport.(*http.Transport).Clone()
	wire.DisableKeepAlives = true // Each accepted admission has one observed dial.
	wire.TLSClientConfig = wire.TLSClientConfig.Clone()
	wire.TLSClientConfig.MinVersion = tls.VersionTLS12
	wire.TLSClientConfig.ServerName = "example.com" // Shared owned httptest certificate; no real DNS.
	wire.DialContext = func(ctx context.Context, _, address string) (net.Conn, error) {
		attempts.Add(1)
		if address == "openapi.alipan.invalid:443" || address == decoy.Listener.Addr().String() {
			rejectedDestinationDials.Add(1)
			address = decoy.Listener.Addr().String()
		}
		return (&net.Dialer{Timeout: 2 * time.Second}).DialContext(ctx, "tcp4", address)
	}
	t.Cleanup(wire.CloseIdleConnections)
	policy := alipanOwnedEgress{api: api.URL, media: media.URL, upload: parts.URL, wire: wire}
	check := func(tr http.RoundTripper, r *http.Request, allow bool) {
		t.Helper()
		resp, err := tr.RoundTrip(r)
		if resp != nil {
			resp.Body.Close()
		}
		if allow {
			if err != nil || resp == nil || resp.StatusCode != http.StatusNoContent {
				t.Fatalf("owned control did not reach its peer: %v", err)
			}
		} else if err == nil || resp != nil || !strings.Contains(err.Error(), "alipan_owned_egress_refused") {
			t.Fatal("unexpected egress without request-gate refusal", resp, err)
		}
	}
	makeReq := func(method, url string, credential bool) *http.Request {
		t.Helper()
		r, e := http.NewRequestWithContext(t.Context(), method, url, nil)
		if e != nil {
			t.Fatal(e)
		}
		if credential {
			r.Header.Set("Authorization", "Bearer synthetic-test-only")
		}
		return r
	}
	// Prove potential destinations reachable directly through this exact
	// underlying fixture transport; neither case ever uses public networking.
	check(wire, makeReq("GET", decoy.URL+"/reachable", false), true)
	check(wire, makeReq("GET", formalShape+"/reachable", false), true)
	if rejectedDestinationDials.Load() != 2 || decoyHits.Load() != 2 {
		t.Fatal("decoy reachability control failed")
	}
	check(policy, makeReq("POST", api.URL+"/oauth/authorize/qrcode", false), true)
	check(policy, makeReq("GET", api.URL+"/oauth/qrcode/owned-SID/status", false), true)
	check(policy, makeReq("POST", api.URL+"/adrive/v1.0/openFile/list", true), true)
	check(policy, makeReq("POST", api.URL+"/adrive/v1.0/openFile/listUploadedParts", true), true)
	check(policy, makeReq("GET", media.URL+"/file?owned_sig=1", false), true)
	check(policy, makeReq("PUT", parts.URL+"/parts/a/b/1?fixture_sig=one", false), true)
	if apiHits.Load() != 4 || mediaHits.Load() != 1 || partHits.Load() != 1 {
		t.Fatal("approved control routes did not reach the distinct owned peers")
	}
	before := attempts.Load()
	wrongHost := makeReq("GET", media.URL+"/file", false)
	wrongHost.Host = "openapi.alipan.invalid:443"
	cookie := makeReq("GET", media.URL+"/file", false)
	cookie.Header["cookie"] = []string{"synthetic-id=owned"}
	for _, r := range []*http.Request{
		makeReq("GET", decoy.URL+"/short-lived", false),
		makeReq("POST", formalShape+"/adrive/v1.0/openFile/list", true),
		makeReq("GET", media.URL+"/file", true),
		makeReq("PUT", parts.URL+"/parts/a/b/1", true),
		makeReq("POST", media.URL+"/adrive/v1.0/openFile/list", true),
		makeReq("GET", parts.URL+"/file", false),
		makeReq("POST", api.URL+"/oauth/access_token", true),
		makeReq("GET", api.URL+"/oauth/users/scopes", false),
		makeReq("POST", api.URL+"/adrive/v1.0/openFile/delete", true),
		makeReq("POST", api.URL+"/adrive/v1.0/openFile/list?other=scope", true),
		wrongHost, cookie,
	} {
		check(policy, r, false)
	}
	readOnly := alipanOwnedEgress{api: api.URL, media: media.URL, wire: wire}
	check(readOnly, makeReq("POST", api.URL+"/adrive/v1.0/openFile/create", true), false)
	check(readOnly, makeReq("POST", api.URL+"/adrive/v1.0/openFile/listUploadedParts", true), false)
	check(readOnly, makeReq("PUT", parts.URL+"/parts/a/b/1", false), false)
	if attempts.Load() != before || rejectedDestinationDials.Load() != 2 || decoyHits.Load() != 2 ||
		apiHits.Load() != 4 || mediaHits.Load() != 1 || partHits.Load() != 1 {
		t.Fatal("refused requests reached a dialer or an owned listener")
	}
	t.Log("Owned approved API/download/write controls passed; deliberately reachable decoy and cross-role refusals reached neither dialer nor server.")
}
