package server

import (
	"encoding/json"
	"net/http"
	"testing"

	"happy.local/happy/internal/cloudstorage"
)

func TestOfficial115OwnerCanConfigureDeviceWithoutEnvironmentHTTPS(t *testing.T) {
	server, owner, stranger := deviceHTTPSFixture(t, false)
	deviceReviewPasswordLogin(t, owner, "fixture-owner")

	const base = "/api/cloud-storage/115-open/"
	if r := stranger.call(t, base+"setup/status", nil); r.status != http.StatusUnauthorized {
		t.Fatalf("profile settings available without tracked owner HTTPS: %d", r.status)
	}
	if r := owner.call(t, base+"begin", struct{}{}); r.status != http.StatusNotFound {
		t.Fatalf("unconfigured device requested provider authorization: %d", r.status)
	}
	pending := owner.call(t, base+"setup/status", nil)
	var status struct {
		Editable   bool   `json:"editable"`
		Configured bool   `json:"configured"`
		Revision   string `json:"revision"`
	}
	if pending.status != http.StatusOK || pending.tls == 0 || json.Unmarshal(pending.body, &status) != nil ||
		!status.Editable || status.Configured || len(status.Revision) != 43 {
		t.Fatalf("first-use managed profile cannot be reviewed from Happy: %d %s", pending.status, pending.body)
	}
	body := map[string]string{"revision": status.Revision, "appId": "owned115", "folder": test115OfficialFolder, "downloadOrigin": test115OfficialBytesOrigin}
	invalid := map[string]string{"revision": status.Revision, "appId": "owned115", "folder": test115OfficialFolder, "downloadOrigin": "https://127.0.0.1"}
	if r := owner.call(t, base+"setup/device", invalid); r.status != http.StatusBadRequest {
		t.Fatalf("accepted unexpected download origin: %d", r.status)
	}
	if r := owner.call(t, base+"setup/device", body); r.status != http.StatusOK {
		t.Fatalf("reviewed scoped profile was not saved: %d %s", r.status, r.body)
	}
	if r := owner.call(t, base+"setup/device", body); r.status != http.StatusPreconditionFailed {
		t.Fatalf("stale profile review could be replayed: %d", r.status)
	}
	after := owner.call(t, base+"status", nil)
	var read cloudstorage.BrowserStatus
	if after.status != http.StatusOK || json.Unmarshal(after.body, &read) != nil ||
		!read.Available || !read.Official115Device || read.Connected || read.Awaiting || read.Folder != test115OfficialFolder {
		t.Fatalf("save did not expose only the newly configured device path: %d %s", after.status, after.body)
	}
	reopened, err := NewWithOrigin(server.gateway, "unused-bootstrap", server.origin, nil)
	if err != nil {
		t.Fatal(err)
	}
	recovered := reopened.regionalProvider(cloudstorage.Official115Provider)
	if recovered == nil || recovered == server.regionalProvider(cloudstorage.Official115Provider) {
		t.Fatal("fresh server did not load an independent persisted profile")
	}
	if st := recovered.Status("independent-owner-session"); !st.Available || st.Connected || st.Awaiting ||
		!st.Official115Device || st.Folder != test115OfficialFolder {
		t.Fatalf("restart did not retain only read-only settings: %+v", st)
	}
	if r := owner.call(t, base+"oauth/callback", nil); r.status != http.StatusNotFound {
		t.Fatalf("device setup enabled a public OAuth callback: %d", r.status)
	}
}
