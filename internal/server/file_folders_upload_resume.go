package server

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"io"
	"net/http"
	"regexp"
	"sync"
	"time"

	"happy.local/happy/internal/core"
	fb "happy.local/happy/internal/filebrowser"
)

const folderResumePath = folderListPath + "/upload-resume"
const folderResumeChunkLimit = 512 << 10
const folderResumeLifetime = 5 * time.Minute

var folderResumeIDWire = regexp.MustCompile(`^[0-9a-f]{32}$`)
var folderResumeSHAWire = regexp.MustCompile(`^[0-9a-f]{64}$`)

// Staging is process-local and private to the current enrolled session.
// It never substitutes for FolderMedia's durable final-commit transaction.
type folderResumeState struct {
	mu     sync.Mutex
	active *folderResumeEntry
}

type folderResumeOwner struct {
	actor, epoch, session string
	version               uint64
	grant                 string
}

type folderResumeEntry struct {
	owner     folderResumeOwner
	id        string
	upload    fb.FolderUploadRequest
	size      int64
	sha256    string
	body      []byte
	expires   time.Time
	timer     *time.Timer
	finishing bool
	claimed   int
}

type folderResumeMeta fb.FolderResumeMeta

type folderResumeReply struct {
	ID     string   `json:"id"`
	Offset int64    `json:"offset"`
	Size   int64    `json:"size"`
	Item   *fb.Item `json:"item,omitempty"`
}

func resumeError(code string) error { return &fb.Error{Code: code} }

func (m *folderResumeMeta) validate(length int64) error {
	if length < 0 || length > folderResumeChunkLimit {
		return resumeError("files_size")
	}
	if m.Action == "start" || m.Action == "continue" {
		if length != 0 || m.Upload == nil || m.ID != "" || m.Offset != 0 ||
			!folderResumeSHAWire.MatchString(m.SHA256) || !folderIDWire.MatchString(m.Upload.Parent) || fb.ValidateName(m.Upload.Name) != nil {
			return resumeError("files_invalid")
		}
		if m.Size < 0 || m.Size > fb.MaxFolderUploadBytes {
			return resumeError("files_size")
		}
		return nil
	}
	if !folderResumeIDWire.MatchString(m.ID) || m.Upload != nil || m.Size != 0 || m.SHA256 != "" {
		return resumeError("files_invalid")
	}
	if m.Action == "chunk" {
		if length == 0 || m.Offset < 0 {
			return resumeError("files_invalid")
		}
		return nil
	}
	if (m.Action != "status" && m.Action != "finish" && m.Action != "cancel") || length != 0 || m.Offset != 0 {
		return resumeError("files_invalid")
	}
	return nil
}

func (s *folderResumeState) clear(e *folderResumeEntry) {
	if s.active == e {
		s.active = nil
		if e.timer != nil {
			e.timer.Stop()
		}
		clear(e.body)
		e.body = nil
	}
}

func (s *folderResumeState) apply(ctx context.Context, owner folderResumeOwner, meta *folderResumeMeta, body []byte, check func() error, publish func(fb.FolderUploadRequest, []byte) (fb.Item, error)) (folderResumeReply, error) {
	if err := meta.validate(int64(len(body))); err != nil {
		return folderResumeReply{}, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if ctx.Err() != nil {
		return folderResumeReply{}, resumeError("files_forbidden")
	}
	if err := check(); err != nil {
		return folderResumeReply{}, err
	}
	now := time.Now()
	e := s.active
	if e != nil && !e.finishing && !now.Before(e.expires) {
		s.clear(e)
		e = nil
	}
	if meta.Action == "start" {
		if e != nil {
			return folderResumeReply{}, resumeError("files_busy")
		}
		var id [16]byte
		if _, err := rand.Read(id[:]); err != nil {
			return folderResumeReply{}, resumeError("files_storage_unavailable")
		}
		e = &folderResumeEntry{owner: owner, id: hex.EncodeToString(id[:]), upload: *meta.Upload, size: meta.Size, sha256: meta.SHA256,
			body: make([]byte, 0, int(meta.Size)), expires: now.Add(folderResumeLifetime)}
		s.active = e
		e.timer = time.AfterFunc(time.Until(e.expires), func() {
			s.mu.Lock()
			defer s.mu.Unlock()
			if s.active == e && !e.finishing {
				s.clear(e)
			}
		})
		return folderResumeReply{ID: e.id, Size: e.size}, nil
	}
	// An explicit continuation names the entire original intent, not a
	// client-supplied stage ID. Hand off each partial prefix at most once.
	// The original timer remains authoritative even if the reply is lost.
	if meta.Action == "continue" {
		if owner.grant == "" || e == nil || e.finishing || e.owner != owner ||
			e.upload != *meta.Upload || e.size != meta.Size || e.sha256 != meta.SHA256 ||
			len(e.body) <= e.claimed || int64(len(e.body)) >= e.size {
			return folderResumeReply{}, resumeError("files_not_found")
		}
		var id [16]byte
		if _, err := rand.Read(id[:]); err != nil {
			return folderResumeReply{}, resumeError("files_storage_unavailable")
		}
		e.id = hex.EncodeToString(id[:])
		e.claimed = len(e.body)
		return folderResumeReply{ID: e.id, Offset: int64(e.claimed), Size: e.size}, nil
	}
	if e == nil || e.owner != owner || e.id != meta.ID {
		return folderResumeReply{}, resumeError("files_not_found")
	}
	if e.finishing {
		return folderResumeReply{}, resumeError("files_busy")
	}
	out := folderResumeReply{ID: e.id, Offset: int64(len(e.body)), Size: e.size}
	switch meta.Action {
	case "status":
		return out, nil
	case "cancel":
		s.clear(e)
		return out, nil
	case "chunk":
		if out.Offset != meta.Offset || int64(len(body)) > e.size-out.Offset {
			return folderResumeReply{}, resumeError("files_conflict")
		}
		e.body = append(e.body, body...)
		out.Offset = int64(len(e.body))
		return out, nil
	case "finish":
		if out.Offset != e.size || publish == nil {
			return folderResumeReply{}, resumeError("files_conflict")
		}
		sum := sha256.Sum256(e.body)
		if hex.EncodeToString(sum[:]) != e.sha256 {
			s.clear(e)
			return folderResumeReply{}, resumeError("files_conflict")
		}
		e.finishing = true
		s.mu.Unlock()
		defer func() { s.mu.Lock(); s.clear(e) }()
		item, err := publish(e.upload, e.body)
		if err != nil {
			return folderResumeReply{}, err
		}
		out.Item = &item
		return out, nil
	}
	return folderResumeReply{}, resumeError("files_invalid")
}

func (s *Server) serveFolderResume(w http.ResponseWriter, r *http.Request, p core.Principal) {
	if r.Method != http.MethodPost {
		fileServerProblem(w, 405, "files_method")
		return
	}
	if r.URL.RawQuery != "" || r.ContentLength < 0 || r.Body == nil {
		fileServerProblem(w, 400, "files_invalid")
		return
	}
	media := r.Header.Values("Content-Type")
	if len(media) != 1 || media[0] != "application/octet-stream" {
		fileServerProblem(w, 415, "files_media")
		return
	}
	header := r.Header.Values("X-Happy-Folder-Resume")
	if len(header) != 1 || len(header[0]) > base64.RawURLEncoding.EncodedLen(fb.MaxRequestBytes) {
		fileServerProblem(w, 400, "files_invalid")
		return
	}
	raw, err := base64.RawURLEncoding.DecodeString(header[0])
	var meta folderResumeMeta
	if err != nil || base64.RawURLEncoding.EncodeToString(raw) != header[0] || fb.DecodeExact(raw, (*fb.FolderResumeMeta)(&meta)) != nil {
		fileServerProblem(w, 400, "files_invalid")
		return
	}
	if err := meta.validate(r.ContentLength); err != nil {
		fileInitializationProblem(w, err)
		return
	}
	timeout := fb.ControlTimeout
	if meta.Action == "finish" {
		timeout = fb.TransferTimeout
	}
	ctx, cancel := context.WithTimeout(r.Context(), timeout)
	defer cancel()
	until, _ := ctx.Deadline()
	rc := http.NewResponseController(w)
	_ = rc.SetReadDeadline(until)
	_ = rc.SetWriteDeadline(until)
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, folderResumeChunkLimit))
	if err != nil || int64(len(body)) != r.ContentLength || ctx.Err() != nil {
		fileServerProblem(w, 400, "files_invalid")
		return
	}
	same := func() bool {
		current, ok := s.filePrincipal(r)
		return ok && current.Role == "owner" && !current.Scoped && current.Actor == p.Actor && current.IdentityEpoch == p.IdentityEpoch &&
			current.Session == p.Session && current.AuthVersion == p.AuthVersion
	}
	var out folderResumeReply
	err = s.gateway.WithEnrolledFolderMedia(ctx, p, func(volume *fb.FolderMedia, access fb.Access) error {
		check := func() error {
			if ctx.Err() != nil || !same() {
				return resumeError("files_forbidden")
			}
			return access.Check()
		}
		if err := check(); err != nil {
			return err
		}
		if meta.Action == "start" || meta.Action == "continue" {
			req := meta.Upload
			current, err := volume.List(access, req.Parent)
			if err != nil {
				return err
			}
			if current.Current.Revision != req.ParentRevision || current.Version != req.Version || current.Generation != req.Generation {
				return resumeError("files_conflict")
			}
			name := fb.NameKey(req.Name)
			for _, v := range current.Children {
				if fb.NameKey(v.Name) == name {
					return resumeError("files_conflict")
				}
			}
			for _, v := range current.Items {
				if fb.NameKey(v.Name) == name {
					return resumeError("files_conflict")
				}
			}
			for _, v := range current.Trash {
				if fb.NameKey(v.Name) == name {
					return resumeError("files_conflict")
				}
			}
		}
		source, ok := access.(interface{ FolderObservation() string })
		if !ok {
			return resumeError("files_forbidden")
		}
		grant := source.FolderObservation()
		if grant == "" {
			return resumeError("files_forbidden")
		}
		var err error
		out, err = s.folderResume.apply(ctx, folderResumeOwner{p.Actor, p.IdentityEpoch, p.Session, p.AuthVersion, grant}, &meta, body, check,
			func(req fb.FolderUploadRequest, b []byte) (fb.Item, error) {
				if err := check(); err != nil {
					return fb.Item{}, err
				}
				return volume.UploadStream(access, req, io.NopCloser(bytes.NewReader(b)), int64(len(b)))
			})
		return err
	})
	if !same() {
		fileServerProblem(w, 401, "unauthorized")
		return
	}
	if err != nil {
		fileInitializationProblem(w, err)
		return
	}
	if ctx.Err() != nil {
		fileInitializationProblem(w, resumeError("files_storage_uncertain"))
		return
	}
	status := http.StatusOK
	if meta.Action == "start" || meta.Action == "finish" {
		status = http.StatusCreated
	}
	fileServerJSON(w, status, out)
}
