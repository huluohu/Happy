package server

import (
	"errors"
	"net/http"

	"happy.local/happy/internal/cloudstorage"

	"happy.local/happy/internal/core"
)

const baiduPresetSaveReviewDomain = "happy:baidu:pair-preset-save:v1\x00"

func (s *Server) regionalStoragePreset(w http.ResponseWriter, r *http.Request, p core.Principal, c regionalStorageProvider, operation string, kind core.PairPresetKind) {
	if r.Header.Get("Content-Encoding") != "" || len(r.TransferEncoding) != 0 || len(r.Trailer) != 0 {
		problem(w, 400, "invalid_input")
		return
	}
	st := c.Status(p.Session)
	// A native read-only restore can inspect the local saved pair. It must
	// not rebind, forget, or resume the pair without its writer profile.
	if (kind == core.PairPresetBaidu && (!st.Directory || (operation != "read" && !st.BaiduScheduleUpload))) || (operation == "save" && ((kind == core.PairPresetReference115 && !st.Reference115Write) || (kind == core.PairPresetAlipan && !st.AlipanWrite))) {
		problem(w, 404, "cloud_storage_unavailable")
		return
	}
	failure := "baidu_preset_unavailable"
	if kind == core.PairPresetReference115 || kind == core.PairPresetAlipan {
		failure = "115_preset_unavailable"
		if kind == core.PairPresetAlipan {
			failure = "alipan_preset_unavailable"
		}
	}
	if operation != "read" {
		s.storagePairPresetMu.Lock()
		defer s.storagePairPresetMu.Unlock()
	}
	if kind == core.PairPresetBaidu && (operation == "save" || operation == "forget") {
		s.storageScheduleMu.Lock()
		running := false
		if job := s.storageSchedule; job != nil && job.provider == baiduPairSchedule {
			select {
			case <-job.done:
			default:
				running = true
			}
		}
		s.storageScheduleMu.Unlock()
		if running {
			problem(w, 409, failure)
			return
		}
	}
	change := core.BaiduPresetChange{Action: operation}
	switch operation {
	case "read":
		if r.Method != "GET" || r.ContentLength != 0 {
			problem(w, 405, "method")
			return
		}
	case "save", "forget":
		if r.Method != "POST" {
			problem(w, 405, "method")
			return
		}
		var in struct {
			ID            string            `json:"id"`
			Remote        string            `json:"remoteFolder,omitempty"`
			Local         *cloudBatchTarget `json:"local"`
			ReviewedGrant string            `json:"reviewedGrant,omitempty"`
		}
		if !decodeFrontendTLS(w, r, &in) {
			return
		}
		if len(in.ID) > 64 || (operation == "save") != (in.Local != nil) || ((kind == core.PairPresetAlipan && operation == "save") != (in.Remote != "")) {
			problem(w, 400, "invalid_input")
			return
		}
		if in.ReviewedGrant != "" && (kind != core.PairPresetBaidu || operation != "save") {
			problem(w, 400, "invalid_input")
			return
		}
		change.Expected = in.ID
		if operation == "save" {
			if !folderIDWire.MatchString(in.Local.Parent) {
				problem(w, 409, failure)
				return
			}
			var source scheduledPresetAccount
			var e error
			remote := st.Folder
			if kind == core.PairPresetAlipan {
				b, ok := c.(scheduledAlipanBinder)
				if !ok {
					problem(w, 409, failure)
					return
				}
				a, bindErr := b.BindAlipanPairSchedule(r.Context(), p.Session, in.Remote)
				if bindErr != nil {
					problem(w, 409, failure)
					return
				}
				remote, source = a.Name(), a
			} else if kind == core.PairPresetBaidu {
				b, ok := c.(scheduledBaiduUploadBinder)
				if !ok {
					problem(w, 409, failure)
					return
				}
				var bound *cloudstorage.BaiduScheduledSource
				bound, e = b.BindBaiduScheduledUpload(p.Session, st.Folder)
				if e == nil && !matchesBaiduGrantReview(baiduPresetSaveReviewDomain, bound.DirectoryGrantFingerprint(), in.ReviewedGrant) {
					problem(w, 409, failure)
					return
				}
				source = bound
			} else {
				b, ok := c.(scheduled115Binder)
				if !ok {
					problem(w, 409, failure)
					return
				}
				source, e = b.Bind115PairSchedule(p.Session, st.Folder)
			}
			if e != nil {
				problem(w, 409, failure)
				return
			}
			key, e := source.PresetAccount(r.Context())
			if e != nil || !source.Active() {
				problem(w, 409, failure)
				return
			}
			change.Remote, change.Binding, change.Folder = remote, key, in.Local.Parent
			change.Revision, change.Version, change.Generation = in.Local.Revision, in.Local.Version, in.Local.Generation
		}
	default:
		problem(w, 404, "not_found")
		return
	}
	if s.runningBuildAuthority(r, p) != 200 || r.Context().Err() != nil {
		problem(w, 409, failure)
		return
	}
	finishRegionalStoragePreset(w, kind, change.Action, failure, func() (*core.BaiduPairPreset, error) {
		return s.gateway.StoragePairPreset(r.Context(), p, kind, change)
	})
}

// finishRegionalStoragePreset projects a single authorized operation. It
// neither replays an uncertain save nor reads back a visible unconfirmed value.
func finishRegionalStoragePreset(w http.ResponseWriter, kind core.PairPresetKind, operation, failure string, execute func() (*core.BaiduPairPreset, error)) {
	preset, err := execute()
	if err != nil {
		if kind == core.PairPresetBaidu && operation == "save" && errors.Is(err, core.ErrStoragePresetDurabilityUnknown) {
			problem(w, http.StatusServiceUnavailable, "baidu_preset_save_outcome_unknown")
			return
		}
		problem(w, http.StatusConflict, failure)
		return
	}
	write(w, http.StatusOK, map[string]any{"preset": preset})
}
