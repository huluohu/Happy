package server

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"sync"
	"time"

	"happy.local/happy/internal/core"
	"happy.local/happy/internal/davsource"
)

const davSyncPath = davFilesListPath + "/sync"

var errDAVSyncAccess = errors.New("files_forbidden")

type davSyncHandler struct {
	engine  *core.NativeDAVSync
	slot    chan struct{}
	mu      sync.Mutex
	pending *davSyncIntent
}
type davSyncIntent struct {
	id      string
	actor   davRegistryIdentity
	scope   core.NativeDAVSyncSelection
	digest  string
	expires time.Time
}

func davSyncRoute(path string) bool {
	return path == davSyncPath || path == davSyncPath+"/preview" || path == davSyncPath+"/apply"
}

// ConfigureDAVSync does not loosen the normal Files or catalog permissions.
func (s *Server) ConfigureDAVSync(reg *core.NativeDAVRegistry, data, reader, writer string) error {
	if !s.requireTLS || reg == nil || s.davRegistry != reg {
		return davsource.ErrInput
	}
	engine, err := core.OpenNativeDAVSync(reg, data, reader, writer)
	if err != nil {
		return err
	}
	s.davSync = &davSyncHandler{engine: engine, slot: make(chan struct{}, 1)}
	return nil
}
func (s *Server) serveDAVSync(w http.ResponseWriter, r *http.Request) {
	principal, ok := s.webdavManagementPrincipal(r)
	if !ok || principal.Role != "owner" || principal.Scoped {
		fileServerProblem(w, 403, "files_forbidden")
		return
	}
	syncer := s.davSync
	if syncer == nil {
		fileServerProblem(w, 404, "dav_sync_disabled")
		return
	}
	if r.URL.RawQuery != "" || r.URL.ForceQuery || r.URL.RawPath != "" {
		davFilesProblem(w, davsource.ErrInput)
		return
	}
	if r.URL.Path == davSyncPath {
		if r.Method != http.MethodGet || r.ContentLength != 0 || len(r.TransferEncoding) != 0 {
			fileServerProblem(w, 405, "files_method")
			return
		}
		fileServerJSON(w, 200, struct {
			Ready bool `json:"ready"`
		}{true})
		return
	}
	if r.Method != http.MethodPost {
		fileServerProblem(w, 405, "files_method")
		return
	}
	access, err := s.fileAccess(r)
	if err != nil {
		fileServerProblem(w, 403, "files_forbidden")
		return
	}
	defer access.Close()
	var in core.NativeDAVSyncSelection
	var apply struct {
		PlanID  string `json:"planId"`
		Confirm bool   `json:"confirm"`
	}
	preview := r.URL.Path == davSyncPath+"/preview"
	if preview {
		var selection struct {
			core.NativeDAVSyncSelection
			Batch json.RawMessage `json:"conflictBatch"`
		}
		if !decodeDAVObject(w, r, &selection, 8<<10, map[string]bool{"from": true, "to": true, "sourceFolder": true, "targetFolder": true, "bidirectional": true, "recursive": true, "preserveConflict": true, "conflictName": true, "conflictIntoTarget": true, "conflictIntoSource": true, "conflictBatch": true}) {
			return
		}
		in = selection.NativeDAVSyncSelection
		if selection.Batch != nil {
			var rows []json.RawMessage
			if json.Unmarshal(selection.Batch, &rows) != nil || len(rows) < 2 || len(rows) > davsource.MaxSyncConflictPairs {
				davFilesProblem(w, davsource.ErrInput)
				return
			}
			in.ConflictBatch = make([]davsource.SyncConflictNames, len(rows))
			for i, row := range rows {
				if !readDAVObject(bytes.NewReader(row), &in.ConflictBatch[i], map[string]bool{"original": true, "intoTarget": true, "intoSource": true}) {
					davFilesProblem(w, davsource.ErrInput)
					return
				}
			}
		}
	} else {
		if !decodeDAVObject(w, r, &apply, 512, map[string]bool{"planId": true, "confirm": true}) {
			return
		}
		if len(apply.PlanID) != 48 || !apply.Confirm {
			davFilesProblem(w, davsource.ErrInput)
			return
		}
	}
	select {
	case syncer.slot <- struct{}{}:
		defer func() { <-syncer.slot }()
	default:
		fileServerProblem(w, 429, "files_busy")
		return
	}
	actor := davAccessIdentity(access)
	initial := s.davFiles.Load()
	ctx, cancel := context.WithTimeout(r.Context(), 90*time.Second)
	defer cancel()
	stop := context.AfterFunc(access.Context(), cancel)
	defer stop()
	check := func() error {
		if access.Check() != nil {
			return errDAVSyncAccess
		}
		if ctx.Err() != nil {
			return davsource.ErrUnavailable
		}
		if initial == nil || s.davFiles.Load() != initial {
			return davsource.ErrRevisionChanged
		}
		return nil
	}
	if err := check(); err != nil {
		syncProblem(w, err)
		return
	}
	// Only this authorized, globally single-flight operation may extend its
	// native listener response budget; the body was already bounded/read.
	if err := http.NewResponseController(w).SetWriteDeadline(time.Now().Add(95 * time.Second)); err != nil {
		syncProblem(w, davsource.ErrUnavailable)
		return
	}
	if preview {
		syncer.mu.Lock()
		syncer.pending = nil
		syncer.mu.Unlock()
		plan, _, err := syncer.engine.Run(ctx, in, "", check)
		if err != nil {
			syncProblem(w, err)
			return
		}
		if err = check(); err != nil {
			syncProblem(w, err)
			return
		}
		var token [24]byte
		if _, err = rand.Read(token[:]); err != nil {
			syncProblem(w, davsource.ErrUnavailable)
			return
		}
		id := hex.EncodeToString(token[:])
		syncer.mu.Lock()
		syncer.pending = &davSyncIntent{id, actor, in, plan.Digest, time.Now().Add(90 * time.Second)}
		syncer.mu.Unlock()
		fileServerJSON(w, 200, struct {
			ID   string             `json:"id"`
			Plan davsource.SyncPlan `json:"plan"`
		}{id, plan})
		return
	}
	syncer.mu.Lock()
	intent := syncer.pending
	valid := intent != nil && intent.id == apply.PlanID && intent.actor == actor && time.Now().Before(intent.expires)
	if valid {
		syncer.pending = nil
	}
	syncer.mu.Unlock()
	if !valid {
		syncProblem(w, davsource.ErrRevisionChanged)
		return
	}
	_, receipt, err := syncer.engine.Run(ctx, intent.scope, intent.digest, check)
	// After a started create we return reconciliation details only to the
	// same still-authorized session, including on successful completion.
	if access.Check() != nil {
		syncProblem(w, errDAVSyncAccess)
		return
	}
	if err == nil {
		fileServerJSON(w, 200, receipt)
		return
	}
	if receipt.State == "stopped" || receipt.State == "unconfirmed" {
		fileServerJSON(w, 409, receipt)
		return
	}
	syncProblem(w, err)
}
func syncProblem(w http.ResponseWriter, err error) {
	switch err {
	case errDAVSyncAccess:
		fileServerProblem(w, 403, "files_forbidden")
	case davsource.ErrSnapshotIneligible:
		fileServerProblem(w, 422, "dav_source_snapshot_ineligible")
	default:
		davFilesProblem(w, err)
	}
}
