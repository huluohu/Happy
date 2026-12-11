package server

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"happy.local/happy/internal/core"
)

func TestRegionalBaiduPresetDurabilityUnknownHTTPDoesNotReplay(t *testing.T) {
	before := &core.BaiduPairPreset{ID: "prior-local-test-preset", Remote: "/approved"}
	staged := &core.BaiduPairPreset{ID: "new-local-test-preset", Remote: "/approved"}
	current := before
	saves, reads := 0, 0
	rec := httptest.NewRecorder()
	finishRegionalStoragePreset(rec, core.PairPresetBaidu, "save", "baidu_preset_unavailable", func() (*core.BaiduPairPreset, error) {
		saves++
		current = staged // The exact owned filesystem fault test proves rename has this effect.
		return staged, fmt.Errorf("synthetic private path /private/test and private bytes: %w", core.ErrStoragePresetDurabilityUnknown)
	})
	if rec.Code != http.StatusServiceUnavailable || saves != 1 || reads != 0 || current != staged {
		t.Fatal("unconfirmed save was not reported once", rec.Code, saves, reads)
	}
	var problem map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &problem); err != nil || len(problem) != 1 ||
		problem["code"] != "baidu_preset_save_outcome_unknown" ||
		rec.Header().Get("Location") != "" || rec.Header().Get("Retry-After") != "" {
		t.Fatal("uncertain response did not preserve the safe, no-retry error envelope")
	}
	if strings.Contains(rec.Body.String(), "/private/test") || strings.Contains(rec.Body.String(), staged.ID) {
		t.Fatal("uncertain response leaked a private path or a false preset receipt")
	}
	rec = httptest.NewRecorder()
	finishRegionalStoragePreset(rec, core.PairPresetBaidu, "read", "baidu_preset_unavailable", func() (*core.BaiduPairPreset, error) {
		reads++
		return current, nil
	})
	var got struct{ Preset *core.BaiduPairPreset }
	if err := json.Unmarshal(rec.Body.Bytes(), &got); err != nil || rec.Code != http.StatusOK ||
		got.Preset == nil || got.Preset.ID != staged.ID || saves != 1 || reads != 1 {
		t.Fatal("explicit readback either did not observe local state or replayed the save")
	}
}

func TestRegionalStoragePresetOtherErrorsKeepConflict(t *testing.T) {
	for _, tc := range []struct {
		kind core.PairPresetKind
		op   string
		err  error
	}{
		{core.PairPresetBaidu, "save", errors.New("owned pre-rename fault")},
		{core.PairPresetBaidu, "forget", core.ErrStoragePresetDurabilityUnknown},
		{core.PairPresetBaidu, "read", core.ErrStoragePresetDurabilityUnknown},
		{core.PairPresetReference115, "save", core.ErrStoragePresetDurabilityUnknown},
		{core.PairPresetAlipan, "save", core.ErrStoragePresetDurabilityUnknown},
	} {
		rec, calls := httptest.NewRecorder(), 0
		finishRegionalStoragePreset(rec, tc.kind, tc.op, "owned_preset_refused", func() (*core.BaiduPairPreset, error) {
			calls++
			return nil, tc.err
		})
		var problem map[string]any
		if err := json.Unmarshal(rec.Body.Bytes(), &problem); err != nil || rec.Code != http.StatusConflict ||
			calls != 1 || len(problem) != 1 || problem["code"] != "owned_preset_refused" {
			t.Fatal("existing conflict route changed", tc.kind, tc.op, rec.Code, calls)
		}
	}
}
