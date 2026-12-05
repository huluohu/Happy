package main

import (
	"bytes"
	"context"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

type syntheticDescribeTrip func(*http.Request) (*http.Response, error)

func (f syntheticDescribeTrip) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestTencentForegroundReviewThenOneInertObservation(t *testing.T) {
	dir := t.TempDir()
	if err := os.Chmod(dir, 0700); err != nil {
		t.Fatal("could not establish private dummy directory")
	}
	path := filepath.Join(dir, "owned-dummy-config.json")
	const dummy = `{"version":"tencent-dnspod-observe-v1","domain":"example.test","domainId":77,"recordId":24,"subDomain":"home","type":"A","lineId":"0","secretId":"DummyLocalID","secretKey":"dummy-operator-fixture-only"}`
	if err := os.WriteFile(path, []byte(dummy), 0600); err != nil {
		t.Fatal("could not create dummy config")
	}
	for _, accept := range []bool{false, true} {
		if err := os.WriteFile(path, []byte(dummy), 0600); err != nil {
			t.Fatal("could not reset dummy config")
		}
		var out bytes.Buffer
		okToQuery := false
		calls := 0
		rt := syntheticDescribeTrip(func(r *http.Request) (*http.Response, error) {
			calls++
			if !okToQuery || r.Host != "dnspod.tencentcloudapi.com" ||
				r.URL.Scheme != "https" || r.Header.Get("X-TC-Action") != "DescribeRecord" {
				t.Fatal("no unconfirmed or non-record dispatch is allowed")
			}
			response := `{"Response":{"RequestId":"synthetic-inert","RecordInfo":{"Id":24,"DomainId":77,"SubDomain":"home","RecordType":"A","RecordLineId":"0","Value":"192.0.2.6","TTL":600,"Enabled":1}}}`
			return &http.Response{StatusCode: 200, Header: http.Header{"Content-Type": {"application/json"}}, Body: io.NopCloser(strings.NewReader(response))}, nil
		})
		err := tencentObserveForeground(t.Context(), path, &out, rt,
			func(_ context.Context, id string, expires time.Time) bool {
				if !strings.Contains(out.String(), "example.test") ||
					!strings.Contains(out.String(), id) || len(id) != 32 || time.Until(expires) <= 0 {
					t.Fatal("exact copied review must precede consent")
				}
				okToQuery = accept
				if accept {
					// The same locally reviewed snapshot is used, not a swapped file.
					if err := os.WriteFile(path, []byte("{}"), 0600); err != nil {
						t.Fatal("could not update dummy file after review")
					}
				}
				return accept
			})
		if accept {
			if err != nil || calls != 1 || !strings.Contains(out.String(), "192.0.2.6") {
				t.Fatalf("owned fixture did not complete one reviewed read: code=%v calls=%d", err, calls)
			}
		} else if err == nil || calls != 0 {
			t.Fatal("cancelled review caused a provider read")
		}
		for _, forbidden := range []string{"DummyLocalID", "dummy-operator", filepath.Base(path), "Authorization"} {
			if strings.Contains(out.String(), forbidden) {
				t.Fatal("review output disclosed private transport or input material")
			}
		}
	}
}

func TestTencentForegroundRejectsTrustOverrideAndUsesFixedTransport(t *testing.T) {
	t.Setenv("SSL_CERT_FILE", "synthetic override")
	if err := runTencentObserve([]string{"--input", "/unread-dummy-config"}); err == nil || err.Error() != "tencent_dnspod_trust_override" {
		t.Fatal("foreground command did not reject explicit trust override")
	}
	tr := tencentDirectTransport()
	if tr.Proxy != nil || !tr.DisableCompression || !tr.DisableKeepAlives ||
		tr.DialContext == nil || tr.TLSClientConfig == nil ||
		tr.TLSClientConfig.ServerName != "dnspod.tencentcloudapi.com" ||
		tr.TLSClientConfig.InsecureSkipVerify {
		t.Fatal("transport must be isolated and hostname-verified")
	}
}
