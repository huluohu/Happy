package server

import (
	"context"
	"net/http"

	"happy.local/happy/internal/cloudstorage"
	"happy.local/happy/internal/core"
	fb "happy.local/happy/internal/filebrowser"
)

// This is an exact terminal local publication attempt, not a receipt.
// It remains private to the original stopped job and ephemeral grant.
type officialInboundImportAttempt struct {
	item                   fb.Item
	checksum, registration string
	before                 fb.FolderRecord
	version, generation    uint64
	scope                  core.MountedFolderMediaReviewScope
}

func (s *Server) officialInboundStoppedImport(p core.Principal, provider, job, revision string) (*storageScheduleJob, *officialInboundImportAttempt) {
	s.storageScheduleMu.Lock()
	defer s.storageScheduleMu.Unlock()
	j := s.storageSchedule
	if s.storageScheduleClosing || !officialInboundSchedule(provider) || !sameBaiduScheduleOwner(j, p) || j.provider != provider ||
		j.status.Active || j.status.State != "check-local" {
		return nil, nil
	}
	if provider == cloudstorage.Official115Provider && (j.status.Official115Job != job || j.status.Official115ReadRevision != revision) ||
		provider == cloudstorage.OfficialAlipanProvider && (j.status.OfficialAlipanJob != job || j.status.OfficialAlipanReadRevision != revision) {
		return nil, nil
	}
	select {
	case <-j.done:
		return j, j.status.officialInboundImportAttempt
	default:
		return nil, nil
	}
}

func (s *Server) checkOfficialInboundScheduledImport(w http.ResponseWriter, r *http.Request, p core.Principal, provider string) {
	changed := officialInboundReviewChanged(provider)
	w.Header().Set("Cache-Control", "no-store")
	if r.Method != http.MethodPost {
		problem(w, http.StatusMethodNotAllowed, "method")
		return
	}
	if r.Header.Get("Content-Encoding") != "" || len(r.Trailer) != 0 || len(r.TransferEncoding) != 0 {
		problem(w, 415, "content_type")
		return
	}
	var in struct {
		Job          string `json:"job"`
		ReadRevision string `json:"readRevision"`
	}
	if !decodeFrontendTLS(w, r, &in) {
		return
	}
	if len(in.Job) != 48 || len(in.ReadRevision) != 64 {
		problem(w, 412, changed)
		return
	}
	job, proof := s.officialInboundStoppedImport(p, provider, in.Job, in.ReadRevision)
	c, ok := s.regionalProvider(provider).(*cloudstorage.BrowserConnection)
	if !ok || proof == nil {
		problem(w, 412, changed)
		return
	}
	var lease scheduledSourceBinding
	var err error
	if provider == cloudstorage.OfficialAlipanProvider {
		lease, err = c.BindOfficialAlipanScheduledRead(p.Session, job.status.Source, in.ReadRevision)
	} else {
		lease, err = c.BindOfficial115ScheduledRead(p.Session, job.status.Source, in.ReadRevision)
	}
	if err != nil {
		problem(w, 412, changed)
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), fb.ControlTimeout)
	defer cancel()
	current := func() bool {
		j, a := s.officialInboundStoppedImport(p, provider, in.Job, in.ReadRevision)
		return j == job && a == proof && lease.Active() && ctx.Err() == nil && s.runningBuildAuthority(r, p) == http.StatusOK
	}
	if !current() {
		problem(w, 412, changed)
		return
	}
	before := proof.before
	view, err := s.gateway.ObserveEnrolledExactImportCandidate(ctx, p, before.ID, proof.checksum, proof.item, func(view fb.FolderListing, a fb.Access) (bool, error) {
		scope, err := s.gateway.PairedFolderMediaScope(a)
		if err != nil {
			return false, err
		}
		if scope != proof.scope || !same115Observation(a, proof.registration) ||
			view.Current.ID != before.ID || view.Current.Name != before.Name || view.Current.Parent != before.Parent {
			return false, &fb.Error{Code: "files_conflict"}
		}
		if !current() {
			return false, &fb.Error{Code: "files_forbidden"}
		}
		if view.Current.Revision == before.Revision && view.Version == proof.version && view.Generation == proof.generation {
			return false, nil
		}
		if view.Current.Revision != before.Revision+1 || view.Version != proof.version+1 || view.Generation != proof.generation+2 {
			return false, &fb.Error{Code: "files_conflict"}
		}
		return true, nil
	})
	if !current() {
		problem(w, 412, changed)
		return
	}
	if err != nil {
		fileInitializationProblem(w, err)
		return
	}
	out := struct {
		Job       string   `json:"job"`
		Candidate *fb.Item `json:"candidate,omitempty"`
	}{Job: in.Job}
	if len(view.Items) == 1 && view.Items[0] == proof.item {
		out.Candidate = &view.Items[0]
	}
	write(w, 200, out)
}
