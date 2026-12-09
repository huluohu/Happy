package server

import (
	"encoding/json"
	"slices"
	"testing"

	"happy.local/happy/internal/cloudstorage"
)

// These are the destination states returned by the existing pair executor.
// A verified transfer must not disappear when its sibling is indeterminate.
func TestRegionalScheduledPairProjectsPartialReceipts(t *testing.T) {
	wire := []byte(`{"uploaded":1,"imported":0,"kept":2,"stopped":true,"steps":[{"name":"accepted.txt","direction":"upload","state":"verified"},{"name":"response-lost.txt","direction":"upload","state":"unknown"},{"name":"waiting.txt","direction":"import","state":"not-started"}]}`)
	var result cloudstorage.BaiduPairView
	if err := json.Unmarshal(wire, &result); err != nil {
		t.Fatal(err)
	}
	want := []storageSchedulePairRow{
		{"accepted.txt", "upload", "verified"},
		{"response-lost.txt", "upload", "unknown"},
		{"waiting.txt", "import", "not-started"},
	}
	for _, provider := range []string{baiduPairSchedule, reference115PairSchedule, alipanPairSchedule, quarkPairSchedule} {
		t.Run(provider, func(t *testing.T) {
			out := regionalScheduledPairStatus(provider, result)
			if out.Uploaded != 1 || out.Imported != 0 || out.Kept != 2 || !slices.Equal(out.PairRows, want) {
				t.Fatalf("partial receipt lost: %+v", out)
			}
		})
	}
	result.Stopped = false
	for _, provider := range []string{baiduPairSchedule, reference115PairSchedule, alipanPairSchedule} {
		t.Run(provider+"/success", func(t *testing.T) {
			out := regionalScheduledPairStatus(provider, result)
			if len(out.PairRows) != 0 || out.Uploaded != 1 || out.Kept != 2 {
				t.Fatalf("changed existing compact success summary: %+v", out)
			}
		})
	}
	if out := regionalScheduledPairStatus(quarkPairSchedule, result); !slices.Equal(out.PairRows, want) {
		t.Fatalf("changed existing Quark receipt: %+v", out)
	}
}
