package core

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestAssistantSummaryOmitsTrustMaterialAndRetainsFingerprint(t *testing.T) {
	s := Spec{Name: "photo", Kind: "http", Listen: "127.0.0.1:18081", Target: "127.0.0.1:19091", UpstreamScheme: "https", TLSRootPEM: "PUBLIC-TRUST-MATERIAL"}
	data := SummarizeServices([]Spec{s})
	b, _ := json.Marshal(data)
	if strings.Contains(string(b), s.TLSRootPEM) || len(data[0].TLSRootFingerprint) != 64 || data[0].Target != s.Target {
		t.Fatal(string(b))
	}
}

func TestServiceSummaryDoesNotDescribeUDPOrStaticAsHTTPUpstream(t *testing.T) {
	for _, kind := range []string{"tcp", "udp", "static"} {
		summary := SummarizeServices([]Spec{{Name: "test", Kind: kind}})
		if summary[0].UpstreamScheme != "" {
			t.Fatal("invented HTTP policy for", kind, summary[0])
		}
	}
}
