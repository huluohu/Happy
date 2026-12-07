package core

import (
	"encoding/json"
	"testing"
)

func TestPairedDNSWebsiteProfilePinsTwoExactOrigins(t *testing.T) {
	file := "/owned-test/sites.json"
	good := pairedDNSWebsiteProfile{Version: 2, Listen: "127.0.0.1:18443", Origin: "https://owned.test:18443",
		Upstream: "127.0.0.1:18080", ChildOrigin: "https://node.owned.test:18443", ChildUpstream: "127.0.0.1:18081",
		TLSInput: "/owned-test/sites-tls.json", RenewalPolicy: "/owned-test/renew.json"}
	raw, _ := json.Marshal(good)
	p, apex, child, e := decodePairedDNSWebsite(raw, file)
	if e != nil || p != good || apex.Host != "owned.test:18443" || child.Host != "node.owned.test:18443" {
		t.Fatal("exact paired website profile refused", e)
	}
	for name, mutation := range map[string]func(*pairedDNSWebsiteProfile){
		"all interfaces":         func(q *pairedDNSWebsiteProfile) { q.Listen = "0.0.0.0:18443" },
		"same upstream":          func(q *pairedDNSWebsiteProfile) { q.ChildUpstream = q.Upstream },
		"upstream loopback loop": func(q *pairedDNSWebsiteProfile) { q.ChildUpstream = q.Listen },
		"upstream outside":       func(q *pairedDNSWebsiteProfile) { q.ChildUpstream = "192.0.2.40:18081" },
		"wildcard route":         func(q *pairedDNSWebsiteProfile) { q.ChildOrigin = "https://*.owned.test:18443" },
		"deeper route":           func(q *pairedDNSWebsiteProfile) { q.ChildOrigin = "https://deep.node.owned.test:18443" },
		"unrelated child":        func(q *pairedDNSWebsiteProfile) { q.ChildOrigin = "https://node.other.test:18443" },
		"mismatched port":        func(q *pairedDNSWebsiteProfile) { q.ChildOrigin = "https://node.owned.test:18444" },
		"same authority":         func(q *pairedDNSWebsiteProfile) { q.ChildOrigin = q.Origin },
		"production": func(q *pairedDNSWebsiteProfile) {
			q.Origin, q.ChildOrigin = "https://example.com:18443", "https://node.example.com:18443"
		},
		"duplicate private paths": func(q *pairedDNSWebsiteProfile) { q.RenewalPolicy = q.TLSInput },
		"inherited site file":     func(q *pairedDNSWebsiteProfile) { q.TLSInput = file },
	} {
		t.Run(name, func(t *testing.T) {
			bad := good
			mutation(&bad)
			src, _ := json.Marshal(bad)
			if _, _, _, e := decodePairedDNSWebsite(src, file); e == nil {
				t.Fatal("unexpected route authority admitted")
			}
		})
	}
	for _, extra := range []string{`,"http01":"127.0.0.1:18082"}`, `,"version":2}`, `,"childOrigin":"https://node.owned.test:18443"}`} {
		ambiguous := append(append([]byte(nil), raw[:len(raw)-1]...), []byte(extra)...)
		if _, _, _, e := decodePairedDNSWebsite(ambiguous, file); e == nil {
			t.Fatal("mixed or ambiguous profile admitted")
		}
	}
}
