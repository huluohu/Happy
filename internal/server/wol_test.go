package server

import (
	"fmt"
	"happy.local/happy/internal/core"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestWOLHTTPClosedIngress(t *testing.T) {
	s := setup(t)
	cookie := login(t, s)
	for _, test := range []struct {
		method, path, body string
		status             int
		code               string
	}{
		{"GET", "/api/wol/interfaces", "", 403, "wol_owner_required"},
		{"POST", "/api/wol/interfaces", "{}", 405, "method"},
		{"GET", "/api/wol/interfaces?foo=bar", "", 400, "invalid_input"},
		{"GET", "/api/wol/interfaces", "{}", 400, "invalid_input"},
		{"GET", "/api/wol/send-preview", "", 405, "method"},
		{"POST", "/api/wol/send-preview", `{"name":"x","name":"x"}`, 400, "invalid_input"},
		{"POST", "/api/wol/send-preview", `{"Name":"x"}`, 400, "invalid_input"},
		{"POST", "/api/wol/send-preview", `{"name":null}`, 400, "invalid_input"},
		{"POST", "/api/wol/send-preview", `{"name":"x","acknowledgmentId":""}`, 400, "invalid_input"},
		{"POST", "/api/wol/send-preview", `{"name":"x","acknowledgmentId":null}`, 400, "invalid_input"},
		{"POST", "/api/wol/send-preview", `{"name":"x","destinationIPv4":"192.168.44.9"}`, 400, "invalid_input"},
		{"POST", "/api/wol/send-preview", `{"name":"\ud800"}`, 400, "invalid_input"},
		{"POST", "/api/wol/send-preview", `{"name":"x"} {}`, 400, "invalid_input"},
		{"POST", "/api/wol/send-preview", strings.Repeat(" ", 4096) + `{}`, 400, "invalid_input"},
		{"POST", "/api/wol/send-execute", fmt.Sprintf(`{"planId":%q,"key":"one","confirm":false}`, strings.Repeat("a", 48)), 400, "confirmation_required"},
		{"POST", "/api/wol/send-execute", fmt.Sprintf(`{"planId":%q,"key":"one","confirm":true,"target":{}}`, strings.Repeat("a", 48)), 400, "invalid_input"},
		{"POST", "/api/wol/send-result", `{"jobId":"x"}`, 400, "invalid_input"},
		{"POST", "/api/wol/send-cancel", `{"jobId":null}`, 400, "invalid_input"},
		{"POST", "/api/wol/unknown-acknowledge", `{"reviewId":"x","confirm":1}`, 400, "invalid_input"},
	} {
		t.Run(test.path+"/"+test.code+"/"+test.body, func(t *testing.T) {
			w := request(s, test.method, test.path, test.body, cookie)
			if w.Code != test.status || strings.TrimSpace(w.Body.String()) != fmt.Sprintf(`{"code":%q}`, test.code) {
				t.Fatal(w.Code, w.Body.String())
			}
		})
	}
	r := httptest.NewRequest("POST", "http://127.0.0.1:16666/api/wol/send-preview", strings.NewReader(`{"name":"x"}`))
	r.Header.Set("Origin", "http://127.0.0.1:16666")
	r.AddCookie(cookie)
	w := httptest.NewRecorder()
	s.ServeHTTP(w, r)
	if w.Code != 415 {
		t.Fatal(w.Code, w.Body.String())
	}
}
func TestWOLHTTPConfigExactShape(t *testing.T) {
	s := setup(t)
	cookie := login(t, s)
	base := `{"kind":"wol","name":"x","enabled":false,"wol":{"mac":"02:11:22:33:44:55","interfaceName":"fixture0","sourceIPv4":"192.168.44.2","subnetCIDR":"192.168.44.0/24","mode":"unicast","destinationIPv4":"192.168.44.3","port":9}}`
	for _, body := range []string{strings.Replace(base, `"port":9`, `"port":9,"Port":9`, 1), strings.Replace(base, `"port":9`, `"port":null`, 1), strings.Replace(base, `"port":9`, `"port":9.0`, 1), strings.Replace(base, `"enabled":false,`, `"enabled":false,"webSocket":false,`, 1), strings.Replace(base, `"enabled":false,`, `"enabled":false,"network":null,`, 1), strings.Replace(base, `"interfaceName":"fixture0"`, `"interfaceName":"\udfff"`, 1)} {
		w := request(s, "POST", "/api/preview", body, cookie)
		if w.Code != 400 || !strings.Contains(w.Body.String(), "invalid_input") {
			t.Fatal(body, w.Code, w.Body.String())
		}
	}
}
func TestWOLHTTPStatusMapping(t *testing.T) {
	s := setup(t)
	for status, codes := range map[int][]string{400: {"wol_invalid", "wol_limit", "wol_duplicate_mac", "wol_disabled"}, 403: {"wol_owner_required", "wol_network_blocked"}, 404: {"wol_unavailable"}, 409: {"wol_frontier_conflict", "wol_ack_required", "wol_ack_stale", "wol_ack_expired", "wol_interface_changed"}, 429: {"wol_busy", "wol_stage_capacity"}, 503: {"wol_platform_unsupported", "wol_interface_unavailable", "wol_interface_limit", "wol_receipt_invalid"}} {
		for _, code := range codes {
			w := httptest.NewRecorder()
			s.err(w, &core.Error{Code: code})
			if w.Code != status {
				t.Errorf("%s: %d want %d", code, w.Code, status)
			}
		}
	}
}
