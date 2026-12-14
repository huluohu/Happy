package server

import (
	"context"
	"encoding/hex"
	"net/http"
	"time"

	"happy.local/happy/internal/core"
)

const dsmReadbackPath = folderListPath + "/dsm-readback/"
const dsmReviewHeader = "X-Happy-DSM-Review"
const dsmManagementOrigin = "https://127.0.0.1:16666"

// The only producer is the startup-bound native installation. Never accept
// plan, script, path, file descriptor or principal from a request.
type dsmReadback struct {
	eligible func(core.Principal) bool
	review   func(context.Context, core.Principal, func(core.DSMRelocationReview) string) error
	active   *dsmPrompt // protected by Server.mu
}

type dsmPrompt struct {
	session, id string
	cancel      context.CancelFunc
	show        chan core.DSMRelocationReview
	answer      chan string
	done        chan bool
}

func (s *Server) canCheckDSM(p core.Principal) bool {
	return s.dsm != nil && s.requireTLS && s.origin == dsmManagementOrigin && p.Role == "owner" && !p.Scoped && s.dsm.eligible(p)
}

// One invocation owns both observations. The callback waits without holding
// server, gateway or storage locks. Cancellation and expiry cannot be resumed.
func (s *Server) runDSMReview(ctx context.Context, job *dsmPrompt, p core.Principal) {
	defer job.cancel()
	e := s.dsm.review(ctx, p, func(r core.DSMRelocationReview) string {
		select {
		case job.show <- r:
		case <-ctx.Done():
			return ""
		}
		select {
		case id := <-job.answer:
			return id
		case <-ctx.Done():
			return ""
		}
	})
	s.mu.Lock()
	if s.dsm.active == job {
		s.dsm.active = nil
	}
	s.mu.Unlock()
	job.done <- e == nil && ctx.Err() == nil
}

func (s *Server) serveDSMReadback(w http.ResponseWriter, r *http.Request, p core.Principal) {
	ids := r.Header.Values(dsmReviewHeader)
	preview := r.URL.Path == dsmReadbackPath+"preview"
	cancel := r.URL.Path == dsmReadbackPath+"cancel"
	if r.Method != "POST" || r.URL.RawQuery != "" || r.ContentLength != 0 || fileInitHeaderPresent(r.Header, "Content-Type") ||
		(!preview && !cancel && r.URL.Path != dsmReadbackPath+"confirm") ||
		(preview && len(ids) != 0) || (!preview && (len(ids) != 1 || len(ids[0]) != 48)) {
		fileServerProblem(w, 400, "files_invalid")
		return
	}
	refuse := func() { fileServerProblem(w, 403, "files_forbidden") }
	// The outer folder handler has checked TLS, Origin, unique cookie, session
	// stamp and full owner. Repeat admission at claim and after native I/O.
	current := func() bool { return r.Context().Err() == nil && s.accountSessionLocked(r, p) && s.canCheckDSM(p) }
	s.mu.Lock()
	if !current() {
		s.mu.Unlock()
		refuse()
		return
	}
	job := s.dsm.active
	if preview {
		if job != nil {
			s.mu.Unlock()
			fileServerProblem(w, 409, "files_busy")
			return
		}
		ctx, stop := context.WithTimeout(context.Background(), 90*time.Second)
		job = &dsmPrompt{session: p.Session, cancel: stop, show: make(chan core.DSMRelocationReview), answer: make(chan string), done: make(chan bool, 1)}
		s.dsm.active = job
		s.mu.Unlock()
		_ = http.NewResponseController(w).SetWriteDeadline(time.Now().Add(50 * time.Second))
		go s.runDSMReview(ctx, job, p)
		select {
		case view := <-job.show:
			s.mu.Lock()
			ok := s.dsm.active == job && current() && len(view.ID) == 48 && time.Now().Before(view.Expires)
			if ok {
				job.id = view.ID
			}
			s.mu.Unlock()
			if !ok {
				stop()
				refuse()
				return
			}
			fileServerJSON(w, 200, map[string]any{"id": view.ID, "expires": view.Expires, "files": view.Files, "bytes": view.Bytes, "receipt": hex.EncodeToString(view.Receipt[:]), "target": hex.EncodeToString(view.Target.Installation[:]), "directory": hex.EncodeToString(view.Target.Directory[:])})
			return
		case <-job.done:
			refuse()
			return
		case <-r.Context().Done():
			stop()
			return
		}
	}
	if job == nil || job.session != p.Session || job.id != ids[0] {
		s.mu.Unlock()
		refuse()
		return
	}
	job.id = "" // consume before dispatch; a failure never rearms the prompt
	s.mu.Unlock()
	defer job.cancel()
	_ = http.NewResponseController(w).SetWriteDeadline(time.Now().Add(50 * time.Second))
	if cancel {
		job.cancel()
	} else {
		select {
		case job.answer <- ids[0]:
		case <-job.done:
			refuse()
			return
		case <-r.Context().Done():
			return
		}
	}
	select {
	case checked := <-job.done:
		s.mu.Lock()
		ok := current()
		s.mu.Unlock()
		if !ok || checked == cancel {
			refuse()
			return
		}
		if cancel {
			fileServerJSON(w, 200, map[string]bool{"cancelled": true})
			return
		}
		fileServerJSON(w, 200, map[string]bool{"checked": true, "authorized": false})
	case <-r.Context().Done():
		return
	}
}
