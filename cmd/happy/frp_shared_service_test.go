package main

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestFRPPeerSharedNamedAdmission(t *testing.T) {
	a, b, token := strings.Repeat("a", 64), strings.Repeat("b", 64), strings.Repeat("c", 64)
	grants, ok := frpSharedServiceGrants("camera", a, "files", b, token)
	if !ok {
		t.Fatal("two distinct named grants rejected")
	}
	for _, v := range []struct{ n1, k1, n2, k2, token string }{
		{"camera", a, "camera", b, token}, {"camera", a, "files", a, token},
		{"camera", a, "files", token, token}, {"camera", token, "files", b, token},
		{"camera", a, "files", "", token}, {"", a, "files", b, token},
		{"bad\"name", a, "files", b, token}, {"camera", a, frpSTCPProxyName, b, token},
	} {
		if _, ok := frpSharedServiceGrants(v.n1, v.k1, v.n2, v.k2, v.token); ok {
			t.Fatal("unsafe grant table accepted", v.n1, v.n2)
		}
	}
	hook := privateFRPAdmissionWithServices("/hook", false, "", grants)
	for _, c := range []struct {
		name, key, kind string
		port            int
		allow           bool
	}{
		{"camera", a, "stcp", 0, true}, {"files", b, "stcp", 0, true}, {"camera", b, "stcp", 0, false},
		{"files", a, "stcp", 0, false}, {frpSTCPProxyName, a, "stcp", 0, false}, {"other", b, "stcp", 0, false},
		{"camera", a, "xtcp", 0, false}, {"camera", a, "tcp", 12900, false}, {"files", b, "stcp", 15800, false},
	} {
		payload, _ := json.Marshal(map[string]any{"version": "0.1.0", "op": "NewProxy", "content": map[string]any{"proxy_name": c.name, "proxy_type": c.kind, "remote_port": c.port, "sk": c.key}})
		req := httptest.NewRequest(http.MethodPost, "/hook?op=NewProxy&version=0.1.0", strings.NewReader(string(payload)))
		req.Header.Set("Content-Type", "application/json")
		w := httptest.NewRecorder()
		hook(w, req)
		var response struct{ Reject *bool }
		if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &response) != nil || response.Reject == nil || *response.Reject == c.allow {
			t.Errorf("wrong admission for %s/%s on %d", c.name, c.kind, c.port)
		}
	}
	for _, role := range []string{"connector", "visitor"} {
		p := frpPeer{role: role, mode: "stcp", service: "camera", target: 17443, visitor: 17444}
		cfg := renderSTCPPeer(p, a, "", "")
		if !strings.Contains(cfg, `"camera"`) || strings.Contains(cfg, `"happy-peer-stcp"`) {
			t.Errorf("%s did not select exact named destination", role)
		}
		p.service = ""
		if !strings.Contains(renderSTCPPeer(p, a, "", ""), `"happy-peer-stcp"`) {
			t.Errorf("%s legacy default changed", role)
		}
	}
}
