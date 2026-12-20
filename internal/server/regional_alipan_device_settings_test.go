package server

import (
	"encoding/json"
	"net/http"
	"testing"
)

func TestOfficialAlipanOwnerCanConfigureDeviceWithoutStartupSecret(t *testing.T) {
	_, owner, stranger := deviceHTTPSFixture(t, false)
	deviceReviewPasswordLogin(t, owner, "fixture-owner")
	const base = "/api/cloud-storage/alipan-open/"
	if r := stranger.call(t, base+"setup/status", nil); r.status != http.StatusUnauthorized {
		t.Fatalf("untracked session read Alibaba settings: %d", r.status)
	}
	if r := owner.call(t, base+"begin", struct{}{}); r.status != http.StatusNotFound {
		t.Fatalf("a clean install could start authorization before supplying a profile: %d", r.status)
	}
	var status struct {
		Editable bool   `json:"editable"`
		Revision string `json:"revision"`
	}
	r := owner.call(t, base+"setup/status", nil)
	if r.status != http.StatusOK || r.tls == 0 || json.Unmarshal(r.body, &status) != nil ||
		!status.Editable || len(status.Revision) != 43 {
		t.Fatalf("standard installation has no owner QR settings path: %d %s", r.status, r.body)
	}
	input := map[string]string{"revision": status.Revision, "appId": "owned-alipan", "account": "owned-account", "drive": "owned-drive", "folder": "owned-folder", "downloadOrigin": "https://owned-body.example"}
	input["folder"] = "root"
	if r = owner.call(t, base+"setup/device", input); r.status != http.StatusBadRequest {
		t.Fatalf("accepted an account-wide root selection: %d", r.status)
	}
	input["folder"] = "owned-folder"
	if r = owner.call(t, base+"setup/device", input); r.status != http.StatusOK {
		t.Fatalf("scoped, secretless profile was not saved: %d %s", r.status, r.body)
	}
	if r = owner.call(t, base+"setup/device", input); r.status != http.StatusPreconditionFailed {
		t.Fatalf("old profile confirmation could be replayed: %d", r.status)
	}
	if r = owner.call(t, base+"oauth/callback", nil); r.status != http.StatusNotFound {
		t.Fatalf("managed QR setup opened an authorization-code callback: %d", r.status)
	}
	r = owner.call(t, base+"status", nil)
	var ready struct {
		Available bool   `json:"available"`
		Connected bool   `json:"connected"`
		QR        bool   `json:"officialAlipanQR"`
		Folder    string `json:"folder"`
	}
	if r.status != http.StatusOK || json.Unmarshal(r.body, &ready) != nil ||
		!ready.Available || !ready.QR || ready.Connected || ready.Folder != input["folder"] {
		t.Fatalf("profile save did not expose only the unconnected reviewed QR mode: %d %s", r.status, r.body)
	}
}
