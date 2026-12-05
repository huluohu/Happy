package core

import (
	"context"
	"encoding/json"
	"fmt"
	"happy.local/happy/internal/ddnscloudflare"
	"strings"
	"testing"
	"time"
)

type independentDNSDeadlineProbe struct {
	deadline time.Time
	present  bool
	calls    int
}

func (p *independentDNSDeadlineProbe) Read(ctx context.Context, r ddnscloudflare.Record) (ddnscloudflare.Snapshot, error) {
	p.deadline, p.present = ctx.Deadline()
	p.calls++
	return ddnscloudflare.Snapshot{Record: r, Content: "192.0.2.1"}, nil
}
func (p *independentDNSDeadlineProbe) Update(ctx context.Context, r ddnscloudflare.Record, _ string) (ddnscloudflare.Snapshot, error) {
	return p.Read(ctx, r)
}
func (p *independentDNSDeadlineProbe) CloseIdleConnections() {}
func TestIndependentCloudflareCustodyForwardsCallerDeadline(t *testing.T) {
	for _, write := range []bool{false, true} {
		t.Run(fmt.Sprint(write), func(t *testing.T) {
			c, e := LoadCloudflareDNSCredentials(dnsPrivateFile(t, dnsCredentialDocument("home-dns", dnsSyntheticZone, dnsSyntheticToken)))
			if e != nil {
				t.Fatal(e)
			}
			defer c.Close()
			probe := &independentDNSDeadlineProbe{}
			c.state.mu.Lock()
			entry := c.state.entries["home-dns"]
			entry.client = probe
			c.state.entries["home-dns"] = entry
			c.state.mu.Unlock()
			h, _, e := c.resolveCloudflareDNSCredential(context.Background(), "home-dns", dnsSyntheticZone)
			if e != nil {
				t.Fatal(e)
			}
			deadline := time.Now().Add(time.Minute)
			ctx, cancel := context.WithDeadline(context.Background(), deadline)
			defer cancel()
			r := ddnscloudflare.Record{ZoneID: dnsSyntheticZone, RecordID: strings.Repeat("b", 32), Name: "home.example", Type: "A"}
			if write {
				_, e = h.Update(ctx, r, "192.0.2.2")
			} else {
				_, e = h.Read(ctx, r)
			}
			if e != nil || probe.calls != 1 {
				t.Fatalf("live operation unavailable: %v calls=%d", e, probe.calls)
			}
			if !probe.present || probe.deadline.After(deadline) {
				t.Fatalf("caller deadline lost/extended: present=%v got=%v want<=%v", probe.present, probe.deadline, deadline)
			}
		})
	}
}
func TestIndependentCloudflareCustodyLiveHandlePrivacy(t *testing.T) {
	path := dnsPrivateFile(t, dnsCredentialDocument("home-dns", dnsSyntheticZone, dnsSyntheticToken))
	c, e := LoadCloudflareDNSCredentials(path)
	if e != nil {
		t.Fatal(e)
	}
	defer c.Close()
	h, inc, e := c.resolveCloudflareDNSCredential(context.Background(), "home-dns", dnsSyntheticZone)
	if e != nil {
		t.Fatal(e)
	}
	for _, v := range []any{h, *h, []cloudflareDNSCredentialHandle{*h}, map[string]cloudflareDNSCredentialHandle{"handle": *h}, struct{ Private cloudflareDNSCredentialHandle }{*h}} {
		for _, format := range []string{"%v", "%+v", "%#v", "%s"} {
			raw := fmt.Sprintf(format, v)
			for _, secret := range []string{dnsSyntheticToken, path, inc} {
				if strings.Contains(raw, secret) {
					t.Fatal("live handle format exposes private material")
				}
			}
		}
		raw, e := json.Marshal(v)
		if e != nil {
			t.Fatal(e)
		}
		for _, secret := range []string{dnsSyntheticToken, path, inc} {
			if strings.Contains(string(raw), secret) {
				t.Fatal("live handle JSON exposes private material")
			}
		}
	}
}
