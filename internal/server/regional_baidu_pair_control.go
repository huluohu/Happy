package server

import (
	"crypto/sha256"
	"encoding/hex"
	"maps"
	"net/http"

	"happy.local/happy/internal/core"
)

// This in-memory view deliberately omits paths, rows, grant/receipt selectors
// and verification actions. It is usable even if the original journal is gone.
type baiduPairLocalView struct {
	Running       bool   `json:"running"`
	Job           string `json:"job,omitempty"`
	State         string `json:"state,omitempty"`
	Rounds        int    `json:"rounds"`
	TotalUploaded int    `json:"totalUploaded"`
	TotalImported int    `json:"totalImported"`
}

func sameBaiduScheduleOwner(j *storageScheduleJob, p core.Principal) bool {
	return j != nil && p.Session != "" && j.owner.Session == p.Session &&
		j.owner.Actor == p.Actor && j.owner.IdentityEpoch == p.IdentityEpoch && j.owner.AuthVersion == p.AuthVersion &&
		j.owner.Role == p.Role && j.owner.Scoped == p.Scoped && maps.Equal(j.owner.ServiceNames, p.ServiceNames)
}

// Caller holds storageScheduleMu. A status selector belongs only to the
// displayed run. It neither grants access nor depends on current cloud custody.
func baiduStopJob(j *storageScheduleJob, p core.Principal, provider string) string {
	if !isBaiduSchedule(provider) || !sameBaiduScheduleOwner(j, p) || j.provider != provider ||
		j.done == nil || j.cancel == nil || len(j.baiduPairReceiptRevision) != 48 {
		return ""
	}
	select {
	case <-j.done:
		return ""
	default:
	}
	domain := "happy:baidu:stop:v1\x00" + provider + "\x00"
	if provider == baiduPairSchedule {
		// Keep the existing local stop contract when the journal disappears.
		domain = "happy:baidu:pair-local-stop:v1\x00"
	}
	id := sha256.Sum256([]byte(domain + j.baiduPairReceiptRevision))
	return hex.EncodeToString(id[:])
}

// Caller holds storageScheduleMu. The revision is generated once per start;
// the derived selector identifies that worker, not the preset or directory.
func localBaiduPairView(j *storageScheduleJob, p core.Principal) baiduPairLocalView {
	if !sameBaiduScheduleOwner(j, p) || j.provider != baiduPairSchedule ||
		j.done == nil || j.cancel == nil || len(j.baiduPairReceiptRevision) != 48 {
		return baiduPairLocalView{}
	}
	v := baiduPairLocalView{State: j.status.State, Rounds: j.status.Rounds,
		TotalUploaded: j.status.TotalUploaded, TotalImported: j.status.TotalImported}
	v.Job = baiduStopJob(j, p, baiduPairSchedule)
	v.Running = v.Job != ""
	return v
}

// regionalStorageRoute has already checked TLS, the tracked session stamp,
// owner authority and provider configuration. No source or volume is opened.
func (s *Server) baiduPairLocalControl(w http.ResponseWriter, r *http.Request, p core.Principal, stop bool) {
	w.Header().Set("Cache-Control", "no-store")
	if len(r.TransferEncoding) != 0 || len(r.Header.Values("Content-Encoding")) != 0 || len(r.Trailer) != 0 {
		problem(w, 400, "invalid_input")
		return
	}
	if !stop {
		if r.Method != http.MethodGet || r.ContentLength != 0 {
			problem(w, 405, "method")
			return
		}
		s.storageScheduleMu.Lock()
		view := localBaiduPairView(s.storageSchedule, p)
		s.storageScheduleMu.Unlock()
		write(w, 200, view)
		return
	}
	if r.Method != http.MethodPost {
		problem(w, 405, "method")
		return
	}
	s.stopBaiduJob(w, r, p, baiduPairSchedule)
}

// Both routes reject an empty legacy request. No session-only fallback:
// another tab may have already replaced the run, even on the same path.
func (s *Server) stopBaiduJob(w http.ResponseWriter, r *http.Request, p core.Principal, provider string) {
	var in struct {
		Job string `json:"job"`
	}
	if !decodeFrontendTLS(w, r, &in) {
		return
	}
	if len(in.Job) != 64 {
		problem(w, 400, "invalid_input")
		return
	}
	// Recheck owner authority after reading the body. Never resolve a
	// replacement by session alone or cancel a different generation.
	if status := s.runningBuildAuthority(r, p); status != 200 {
		problem(w, status, "cloud_storage_owner_required")
		return
	}
	s.storageScheduleMu.Lock()
	j := s.storageSchedule
	if r.Context().Err() != nil || baiduStopJob(j, p, provider) != in.Job {
		s.storageScheduleMu.Unlock()
		problem(w, 409, "cloud_storage_busy")
		return
	}
	j.cancel()
	s.storageScheduleMu.Unlock()
	select {
	case <-j.done:
		write(w, 200, map[string]bool{"stopped": true})
	case <-r.Context().Done():
		problem(w, 409, "cloud_storage_busy")
	}
}
