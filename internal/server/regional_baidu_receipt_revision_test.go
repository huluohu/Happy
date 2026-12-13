package server

import (
	"crypto/sha256"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"happy.local/happy/internal/cloudstorage"
	"happy.local/happy/internal/core"
)

func TestBaiduPairReceiptRevisionSelectsExactTerminalJob(t *testing.T) {
	grant := sha256.Sum256([]byte("owned synthetic grant"))
	done := make(chan struct{})
	close(done)
	first, second := strings.Repeat("1", 48), strings.Repeat("2", 48)
	makeJob := func(localID, revision string) *storageScheduleJob {
		return &storageScheduleJob{
			provider: baiduPairSchedule, owner: core.Principal{Session: "owned session"},
			done: done, target: cloudBatchTarget{Parent: localID},
			baiduGrantFingerprint: grant, baiduPairReceiptRevision: revision,
			status: storageScheduleStatus{
				State: "check-remote", Source: "same local label", Target: "/approved",
				PairRows:       []storageSchedulePairRow{{Name: "same.txt", Direction: "upload", State: "unknown"}},
				baiduPairProof: cloudstorage.BaiduFileDigest{Name: "same.txt", Size: 2, SHA256: strings.Repeat("3", 64)},
			},
		}
	}
	a, b := makeJob("d-"+strings.Repeat("a", 32), first), makeJob("d-"+strings.Repeat("b", 32), second)
	s := &Server{storageSchedule: a}
	selectJob := func(revision string) *storageScheduleJob {
		j, _ := s.currentBaiduReceipt(baiduPairSchedule, "owned session", "/approved", grant, revision)
		return j
	}
	if selectJob(first) != a {
		t.Fatal("original exact revision was not admitted")
	}
	s.storageSchedule = b
	for _, unusable := range []string{"", first, strings.Repeat("0", 48)} {
		if selectJob(unusable) != nil {
			t.Fatal("missing, retired or mismatched receipt selected the new local folder")
		}
	}
	if selectJob(second) != b {
		t.Fatal("fresh explicit revision did not select its terminal job")
	}
}

func TestBaiduPairReceiptRevisionRejectsShortEntropy(t *testing.T) {
	if got, err := readBaiduPairReceiptRevision(strings.NewReader(strings.Repeat("a", 23))); err == nil || got != "" {
		t.Fatal("short entropy produced a usable revision")
	}
	if got, err := readBaiduPairReceiptRevision(strings.NewReader(strings.Repeat("a", 24))); err != nil || got != strings.Repeat("61", 24) {
		t.Fatal("full entropy did not produce the expected opaque encoding")
	}
}

func TestBaiduPairReceiptDoesNotExtendManualVerifierWire(t *testing.T) {
	for _, tc := range []struct {
		pair     bool
		body     string
		ok       bool
		revision string
	}{
		{false, `{"name":"owned.txt"}`, true, ""},
		{false, `{"name":"owned.txt","receiptRevision":""}`, false, ""},
		{false, `{"name":"owned.txt","receiptRevision":"not-a-manual-field"}`, false, ""},
		{true, `{"name":"owned.txt","receiptRevision":"owned-pair-wire"}`, true, "owned-pair-wire"},
	} {
		r := httptest.NewRequest(http.MethodPost, "/api/cloud-storage/baidu/verify-file", strings.NewReader(tc.body))
		r.Header.Set("Content-Type", "application/json")
		rec := httptest.NewRecorder()
		input, revision, ok := decodeBaiduVerifyFile(rec, r, tc.pair)
		if ok != tc.ok || revision != tc.revision || (ok && input.Name != "owned.txt") ||
			(!ok && rec.Code != http.StatusBadRequest) {
			t.Fatal("unexpected verifier decode result")
		}
	}
}
