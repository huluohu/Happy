package cloudstorage

import (
	"bytes"
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"image/png"
	"io"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestOfficial115DeviceOnlyOwnerAndOnlyOneExchange(t *testing.T) {
	ctx := context.Background()
	var calls, exchanges atomic.Int32
	exchanging := make(chan struct{})
	out := func(v string) (*http.Response, error) {
		return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(v))}, nil
	}
	tr := official115TestTransport(func(r *http.Request) (*http.Response, error) {
		calls.Add(1)
		switch r.URL.Host + r.URL.Path {
		case "passportapi.115.com/open/authDeviceCode":
			return out(`{"state":1,"code":0,"data":{"uid":"owned-device","time":1234,"sign":"owned-sign","qrcode":"https://owned.invalid/qr"}}`)
		case "qrcodeapi.115.com/get/status/":
			return out(`{"state":1,"code":0,"data":{"status":2}}`)
		case "passportapi.115.com/open/deviceCodeToToken":
			if exchanges.Add(1) == 1 {
				close(exchanging)
			}
			<-r.Context().Done()
			// Even if an in-flight response arrives after disconnect, it must not attach.
			return out(`{"state":1,"code":0,"data":{"access_token":"owned-token","expires_in":3600}}`)
		default:
			t.Error("unexpected egress")
			return nil, ErrProvider
		}
	})
	c, e := NewOfficial115Device("owned115", "51", "https://files115.example", tr)
	if e != nil {
		t.Fatal(e)
	}
	x, e := c.BeginOfficial115Device(ctx, "owner")
	if e != nil {
		t.Fatal(e)
	}
	imageBytes, e := base64.StdEncoding.DecodeString(x.QRPNG)
	if e != nil {
		t.Fatal(e)
	}
	cfg, e := png.DecodeConfig(bytes.NewReader(imageBytes))
	if e != nil || cfg.Width < 240 || cfg.Width != cfg.Height || x.URL != "" || len(x.Handle) != 43 {
		t.Fatal("invalid local QR response")
	}
	if s := c.Status("other"); s.Awaiting || s.Connected {
		t.Fatal("another session can see active consent")
	}
	if _, e = c.BeginOfficial115Device(ctx, "owner"); !errors.Is(e, ErrScope) || !c.Status("owner").Awaiting || calls.Load() != 1 {
		t.Fatal("owner replaced a live device challenge")
	}
	if _, e = c.BeginOfficial115Device(ctx, "other"); !errors.Is(e, ErrScope) {
		t.Fatal("another session replaced consent")
	}
	if _, e = c.PollOfficial115Device(ctx, "other", x.Handle); !errors.Is(e, ErrScope) {
		t.Fatal("other session polled")
	}
	if _, e = c.PollOfficial115Device(ctx, "owner", strings.Repeat("x", 43)); !errors.Is(e, ErrScope) {
		t.Fatal("guessed handle polled")
	}
	if e = c.Complete(ctx, "owner", x.Handle, "bogus"); !errors.Is(e, ErrScope) || calls.Load() != 1 {
		t.Fatal("callback path used in device mode")
	}
	result := make(chan error, 1)
	go func() { _, err := c.PollOfficial115Device(ctx, "owner", x.Handle); result <- err }()
	select {
	case <-exchanging:
	case <-time.After(time.Second):
		t.Fatal("exchange did not start")
	}
	if _, e = c.PollOfficial115Device(ctx, "owner", x.Handle); !errors.Is(e, ErrScope) {
		t.Fatal("second exchange allowed")
	}
	c.Disconnect("other")
	if s := c.Status("owner"); !s.Awaiting {
		t.Fatal("other owner canceled permission")
	}
	c.Disconnect("owner")
	select {
	case e = <-result:
		if !errors.Is(e, ErrScope) {
			t.Fatal(e)
		}
	case <-time.After(time.Second):
		t.Fatal("disconnect did not cancel exchange")
	}
	if _, e = c.PollOfficial115Device(ctx, "owner", x.Handle); !errors.Is(e, ErrScope) {
		t.Fatal("consumed attempt still usable")
	}
	if s := c.Status("owner"); s.Awaiting || s.Connected || calls.Load() != 3 || exchanges.Load() != 1 {
		t.Fatal("canceled 115 attempt leaked", s, calls.Load(), exchanges.Load())
	}
}

func TestOfficial115DeviceDoesNotPollAfterExpiry(t *testing.T) {
	var calls int
	tr := official115TestTransport(func(*http.Request) (*http.Response, error) {
		calls++
		return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(`{"state":1,"code":0,"data":{"uid":"owned-device","time":1234,"sign":"owned-sign","qrcode":"exact opaque bytes"}}`))}, nil
	})
	c, e := NewOfficial115Device("owned115", "51", "https://files115.example", tr)
	if e != nil {
		t.Fatal(e)
	}
	now := time.Unix(1800000000, 0)
	c.clock = func() time.Time { return now }
	const owner = "owned"
	p, e := c.BeginOfficial115Device(context.Background(), owner)
	if e != nil {
		t.Fatal(e)
	}
	now = now.Add(official115DeviceAge)
	if state, e := c.PollOfficial115Device(context.Background(), owner, p.Handle); state != "" || !errors.Is(e, ErrScope) || calls != 1 {
		t.Fatal(fmt.Sprintf("expired attempt used: state %q, err %v, calls %d", state, e, calls))
	}
}
