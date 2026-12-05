package dlnaservice

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestGENAOwnedCallbackInitialEventRenewAndUnsubscribe(t *testing.T) {
	events := make(chan struct {
		header http.Header
		body   string
	}, 4)
	callback := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(io.LimitReader(r.Body, 65536))
		events <- struct {
			header http.Header
			body   string
		}{r.Header.Clone(), string(b)}
		w.WriteHeader(200)
	}))
	defer callback.Close()
	target := netip.MustParseAddrPort(strings.TrimPrefix(callback.URL, "http://"))
	s, _ := startFixture(t, func(c *Config) { c.EventTargets = []netip.AddrPort{target} })
	for _, service := range []string{"content", "connection"} {
		url := s.Address() + "/upnp/event/" + service
		code, h, b := request(t, "SUBSCRIBE", url, "", map[string]string{"NT": "upnp:event", "CALLBACK": "<" + callback.URL + "/event>", "TIMEOUT": "Second-30"})
		sid := h.Get("SID")
		if code != 200 || !strings.HasPrefix(sid, "uuid:") || h.Get("TIMEOUT") != "Second-30" {
			t.Fatalf("subscribe %d %v %s", code, h, b)
		}
		select {
		case event := <-events:
			if event.header.Get("NT") != "upnp:event" || event.header.Get("NTS") != "upnp:propchange" || event.header.Get("SID") != sid || event.header.Get("SEQ") != "0" {
				t.Fatalf("event headers %v", event.header)
			}
			if service == "content" && !strings.Contains(event.body, "<SystemUpdateID>") {
				t.Fatal(event.body)
			}
			if service == "connection" && (!strings.Contains(event.body, "<SourceProtocolInfo>") || !strings.Contains(event.body, "<CurrentConnectionIDs>0</CurrentConnectionIDs>")) {
				t.Fatal(event.body)
			}
		case <-time.After(time.Second):
			t.Fatal("initial GENA event missing")
		}
		code, h, _ = request(t, "SUBSCRIBE", url, "", map[string]string{"SID": sid, "TIMEOUT": "Second-60"})
		if code != 200 || h.Get("SID") != sid || h.Get("TIMEOUT") != "Second-60" {
			t.Fatalf("renew %d %v", code, h)
		}
		code, _, _ = request(t, "UNSUBSCRIBE", url, "", map[string]string{"SID": sid})
		if code != 200 {
			t.Fatal(code)
		}
		code, _, _ = request(t, "UNSUBSCRIBE", url, "", map[string]string{"SID": sid})
		if code != 412 {
			t.Fatal(code)
		}
	}
}
func TestGENARejectsUnapprovedDestinationAndExpiredSID(t *testing.T) {
	s, _ := startFixture(t, func(c *Config) { c.EventTargets = []netip.AddrPort{netip.MustParseAddrPort("127.0.0.1:1")} })
	url := s.Address() + "/upnp/event/content"
	for _, headers := range []map[string]string{{"NT": "upnp:event", "CALLBACK": "<http://127.0.0.1:2/events>"}, {"NT": "upnp:event", "CALLBACK": "<http://example.com/events>"}, {"NT": "upnp:event", "CALLBACK": "<http://127.0.0.1:1/../secret>"}, {"SID": "uuid:unknown"}, {"NT": "upnp:event", "SID": "uuid:unknown", "CALLBACK": "<http://127.0.0.1:1/events>"}} {
		code, _, _ := request(t, "SUBSCRIBE", url, "", headers)
		if code != 412 && code != 400 {
			t.Fatalf("bad subscription got %d", code)
		}
	}
}

func TestGENASubscriptionExpiryQuotaAndNoRedirect(t *testing.T) {
	var redirected atomic.Int32
	forbidden := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { redirected.Add(1); w.WriteHeader(200) }))
	defer forbidden.Close()
	approved := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(200) }))
	defer approved.Close()
	target := netip.MustParseAddrPort(strings.TrimPrefix(approved.URL, "http://"))
	s, _ := startFixture(t, func(c *Config) { c.EventTargets = []netip.AddrPort{target} })
	url := s.Address() + "/upnp/event/content"
	code, h, _ := request(t, "SUBSCRIBE", url, "", map[string]string{"NT": "upnp:event", "CALLBACK": "<" + approved.URL + "/event>", "TIMEOUT": "Second-1"})
	if code != 200 {
		t.Fatal(code)
	}
	sid := h.Get("SID")
	time.Sleep(1100 * time.Millisecond)
	code, _, _ = request(t, "SUBSCRIBE", url, "", map[string]string{"SID": sid})
	if code != 412 {
		t.Fatalf("expired subscription renewed %d", code)
	}
	for i := 0; i < maxSubscriptions; i++ {
		code, _, _ = request(t, "SUBSCRIBE", url, "", map[string]string{"NT": "upnp:event", "CALLBACK": "<" + approved.URL + "/event>"})
		if code != 200 {
			t.Fatalf("quota %d status %d", i, code)
		}
	}
	code, _, _ = request(t, "SUBSCRIBE", url, "", map[string]string{"NT": "upnp:event", "CALLBACK": "<" + approved.URL + "/event>"})
	if code != 503 {
		t.Fatalf("quota not enforced %d", code)
	}
	redirectReached := make(chan struct{}, 1)
	redirect := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		redirectReached <- struct{}{}
		http.Redirect(w, r, forbidden.URL+"/not-approved", 302)
	}))
	defer redirect.Close()
	s2, _ := startFixture(t, func(c *Config) {
		c.EventTargets = []netip.AddrPort{netip.MustParseAddrPort(strings.TrimPrefix(redirect.URL, "http://"))}
	})
	code, _, _ = request(t, "SUBSCRIBE", s2.Address()+"/upnp/event/content", "", map[string]string{"NT": "upnp:event", "CALLBACK": "<" + redirect.URL + "/event>"})
	if code != 200 {
		t.Fatal(code)
	}
	select {
	case <-redirectReached:
	case <-time.After(time.Second):
		t.Fatal("approved callback was not attempted")
	}
	s2.Close(context.Background())
	if redirected.Load() != 0 {
		t.Fatal("unapproved redirect followed")
	}
}
