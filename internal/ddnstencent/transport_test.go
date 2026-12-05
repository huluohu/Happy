package ddnstencent

import (
	"context"
	"errors"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"
)

type fixtureTrip func(*http.Request) (*http.Response, error)

func (f fixtureTrip) RoundTrip(req *http.Request) (*http.Response, error) { return f(req) }

type fixtureBody struct {
	io.Reader
	closed bool
}

func (b *fixtureBody) Close() error { b.closed = true; return nil }

var fixtureTime = time.Unix(1767318420, 0).In(time.FixedZone("fixture-civil-zone", -6*3600))

func fixtureTC3Credentials() tc3Credentials {
	return tc3Credentials{secretID: "DummyFixtureID01", secretKey: []byte("dummy-signing-key")}
}

func TestDescribeTC3SignsExactReadAndAdoptsOneBoundedReply(t *testing.T) {
	body := &fixtureBody{Reader: strings.NewReader(fixtureDescribe)}
	calls := 0
	transport := fixtureTrip(func(r *http.Request) (*http.Response, error) {
		calls++
		if r.Method != "POST" || r.URL.String() != "https://dnspod.tencentcloudapi.com/" ||
			r.Host != "dnspod.tencentcloudapi.com" || r.URL.RawQuery != "" ||
			r.Header.Get("X-TC-Action") != "DescribeRecord" ||
			r.Header.Get("X-TC-Version") != "2021-03-23" ||
			r.Header.Get("X-TC-Timestamp") != "1767318420" ||
			r.Header.Get("X-TC-Region") != "" || r.Header.Get("X-TC-Token") != "" ||
			r.Header.Get("Content-Type") != "application/json" {
			t.Fatal("fixed DescribeRecord transport contract differs")
		}
		deadline, ok := r.Context().Deadline()
		if !ok || time.Until(deadline) > 4*time.Second || time.Until(deadline) <= 0 {
			t.Fatal("request does not carry its bounded context")
		}
		raw, err := io.ReadAll(r.Body)
		if err != nil || string(raw) != `{"Domain":"example.test","RecordId":2401}` {
			t.Fatal("unexpected signed request body")
		}
		// Independently calculated from the official TC3 steps with a Python
		// hashlib/hmac fixture and this exact dummy key and body.
		const want = "TC3-HMAC-SHA256 Credential=DummyFixtureID01/2026-01-02/dnspod/tc3_request, SignedHeaders=content-type;host;x-tc-action, Signature=0a4f12f50fb1c4a627743e3997f01648fa95f60862ccf8b1f684a2c6330a11e8"
		if r.Header.Get("Authorization") != want {
			t.Fatal("dummy TC3 golden signature differs")
		}
		return &http.Response{
			StatusCode: 200, Header: http.Header{"Content-Type": {"application/json; charset=utf-8"}},
			Body: body,
		}, nil
	})
	got, err := readDescribeRecord(context.Background(), fixtureSelection(), fixtureTime, fixtureTC3Credentials(), transport)
	if err != nil || got.Value.String() != "192.0.2.7" || !body.closed || calls != 1 {
		t.Fatal("exact read was not accepted/closed exactly once")
	}
}

func TestDescribeTC3DoesNotRedirectRetryOrReportRawTransportDetails(t *testing.T) {
	for _, c := range []struct {
		status int
		header http.Header
		body   string
	}{
		{307, http.Header{"Location": {"/other"}}, fixtureDescribe},
		{503, http.Header{"Content-Type": {"application/json"}}, fixtureDescribe},
		{200, http.Header{"Content-Type": {"text/plain"}}, fixtureDescribe},
		{200, http.Header{"Content-Type": {"application/json"}, "Content-Encoding": {"gzip"}}, fixtureDescribe},
		{200, http.Header{"Content-Type": {"application/json"}}, strings.Repeat(" ", (64<<10)+1)},
	} {
		calls := 0
		body := &fixtureBody{Reader: strings.NewReader(c.body)}
		trip := fixtureTrip(func(*http.Request) (*http.Response, error) {
			calls++
			return &http.Response{StatusCode: c.status, Header: c.header, Body: body}, nil
		})
		got, err := readDescribeRecord(context.Background(), fixtureSelection(), fixtureTime, fixtureTC3Credentials(), trip)
		if err == nil || err.Error() != "tencent_dnspod_observation_unavailable" || got.Value.IsValid() || calls != 1 || !body.closed {
			t.Fatal("non-observation must not be followed, retried, leaked or adopted")
		}
	}
	trip := fixtureTrip(func(*http.Request) (*http.Response, error) {
		return nil, errors.New("synthetic internal transport diagnostic")
	})
	if _, err := readDescribeRecord(context.Background(), fixtureSelection(), fixtureTime, fixtureTC3Credentials(), trip); err == nil || err.Error() != "tencent_dnspod_observation_unavailable" {
		t.Fatal("transport diagnostic must not escape")
	}
}

func TestDescribeTC3NeedsExplicitTransportAndUncancelledValidInput(t *testing.T) {
	trip := fixtureTrip(func(*http.Request) (*http.Response, error) {
		t.Fatal("cancelled or incomplete input must not invoke transport")
		return nil, nil
	})
	cancelled, stop := context.WithCancel(context.Background())
	stop()
	for _, args := range []struct {
		ctx   context.Context
		sel   Selection
		creds tc3Credentials
		rt    http.RoundTripper
	}{
		{cancelled, fixtureSelection(), fixtureTC3Credentials(), trip},
		{context.Background(), Selection{}, fixtureTC3Credentials(), trip},
		{context.Background(), fixtureSelection(), tc3Credentials{}, trip},
		{context.Background(), fixtureSelection(), fixtureTC3Credentials(), nil},
	} {
		if _, err := readDescribeRecord(args.ctx, args.sel, fixtureTime, args.creds, args.rt); err == nil {
			t.Fatal("incomplete read unexpectedly succeeded")
		}
	}
}

type fixtureRead func([]byte) (int, error)

func (f fixtureRead) Read(p []byte) (int, error) { return f(p) }

func TestDescribeTC3RejectsAnOtherwiseValidReplyAfterCancellation(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	body := &fixtureBody{Reader: fixtureRead(func(p []byte) (int, error) {
		cancel()
		return copy(p, fixtureDescribe), io.EOF
	})}
	trip := fixtureTrip(func(*http.Request) (*http.Response, error) {
		return &http.Response{
			StatusCode: 200, Header: http.Header{"Content-Type": {"application/json"}}, Body: body,
		}, nil
	})
	observed, err := readDescribeRecord(ctx, fixtureSelection(), fixtureTime, fixtureTC3Credentials(), trip)
	if err == nil || observed.Value.IsValid() || !body.closed {
		t.Fatal("a reply cannot be adopted when cancellation occurred during its read")
	}
}
