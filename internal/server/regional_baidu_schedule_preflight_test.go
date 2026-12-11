//go:build linux || darwin

package server

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"strings"
	"testing"

	"happy.local/happy/internal/cloudstorage"
)

// The real owned HTTPS fixture has fresh explicit consent and a working writer
// profile but no media registration. A saved-pair-shaped request must stop at
// local eligibility before provider account lookup; its placeholder preset cannot
// name a persisted pair on this unregistered instance.
func checkBaiduSavedPairLocalPreflight(t *testing.T, c *deviceHTTPSClient, base, folder string, counts func() [4]int32) {
	t.Helper()
	before := counts()
	var status cloudstorage.BrowserStatus
	got := c.call(t, base+"status", nil)
	if got.status != http.StatusOK || json.Unmarshal(got.body, &status) != nil || !status.Connected || len(status.BaiduGrantID) != 43 {
		t.Fatal("fresh owner grant was not ready for local preflight", got.status)
	}
	digest := sha256.Sum256([]byte(status.BaiduGrantID))
	scoped := sha256.New()
	scoped.Write([]byte("happy:baidu:saved-pair-start:v1\x00"))
	scoped.Write(digest[:])
	request := map[string]any{
		"remoteFolder":  folder,
		"localSource":   cloudBatchTarget{Parent: "root", Revision: 1, Version: 1, Generation: 1},
		"confirm":       true,
		"presetId":      strings.Repeat("1", 32),
		"reviewedGrant": strings.Repeat("0", 64),
	}
	wrong := c.call(t, base+"pair-schedule/start", request)
	if wrong.status != http.StatusConflict || !strings.Contains(string(wrong.body), "baidu_preset_unavailable") || counts() != before {
		t.Fatal("grant review must fail before local preflight or provider lookup", wrong.status, string(wrong.body))
	}
	request["reviewedGrant"] = hex.EncodeToString(scoped.Sum(nil))
	absent := c.call(t, base+"pair-schedule/start", request)
	if absent.status != http.StatusServiceUnavailable || !strings.Contains(string(absent.body), "files_storage_unavailable") || counts() != before {
		t.Fatal("unavailable local media did not refuse saved-pair-shaped Start before provider lookup", absent.status, string(absent.body), counts(), before)
	}
	var schedule storageScheduleStatus
	idle := c.call(t, base+"pair-schedule/status", nil)
	if idle.status != http.StatusOK || json.Unmarshal(idle.body, &schedule) != nil || schedule.State != "idle" || schedule.Active ||
		schedule.Rounds != 0 || schedule.Uploaded != 0 || schedule.Imported != 0 || counts() != before {
		t.Fatal("refused saved-pair admission started a job or contacted provider", idle.status)
	}
}
