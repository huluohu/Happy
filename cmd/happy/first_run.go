package main

import (
	"context"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"io"
	"io/fs"
	"log"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

	"happy.local/happy/internal/core"
	"happy.local/happy/internal/firstrun"
	"happy.local/happy/internal/server"
)

// containerStoragePath is where the Compose file mounts the dedicated file directory.
const containerStoragePath = "/var/lib/happy-storage"

// firstRunEnrollment registers the new owner's file library on the storage
// mount. Only tests replace it; no flag, HTTP route or configuration selects it.
var firstRunEnrollment = enrollFirstRunFolders

// firstRunPending reports whether this instance still waits for its first
// owner: a private setup code exists and the local state opens.
func firstRunPending(data, policyPath string) (bool, error) {
	stored, e := firstrun.Load(data)
	if e != nil || stored == "" {
		return false, e
	}
	policy, e := core.LoadLocalIdentityPolicy(policyPath)
	if e != nil {
		return false, e
	}
	c, e := core.OpenLocalIdentity(filepath.Join(data, "state.json"), policy)
	if e != nil {
		return false, e
	}
	c.Close()
	return true, nil
}

// claimFirstRun turns a setup submission into the first owner and the file
// library, then discards the setup code. The code is checked first and in
// constant time, so a caller without it learns nothing about the other fields.
func claimFirstRun(ctx context.Context, data, policyPath, storage string, claim server.FirstRunClaim) error {
	offered, ok := firstrun.Normalize(claim.Ticket)
	stored, e := firstrun.Load(data)
	if !ok || e != nil || subtle.ConstantTimeCompare([]byte(offered), []byte(strings.ReplaceAll(stored, "-", ""))) != 1 {
		return errors.New("first_run_ticket_invalid")
	}
	if claim.Password != claim.Confirm {
		return errors.New("invalid_input")
	}
	policy, e := core.LoadLocalIdentityPolicy(policyPath)
	if e != nil {
		return errors.New("first_run_unavailable")
	}
	state := filepath.Join(data, "state.json")
	c, e := core.OpenLocalIdentity(state, policy)
	if e != nil {
		return firstRunRefusal(e)
	}
	plan, e := c.Preview(core.LocalIdentityDraft{Operation: "initialize", Username: claim.Username, DisplayName: claim.DisplayName}, claim.Password)
	if e == nil {
		_, e = c.Execute(plan.ID, true)
	}
	c.Close()
	// An owner created by an interrupted earlier claim stays; the enrollment
	// below then proves that the submitted account is that owner.
	if e != nil && e.Error() != "local_initialize_unavailable" {
		return firstRunRefusal(e)
	}
	if e = firstRunEnrollment(ctx, data, policyPath, storage, claim.Username, claim.Password); e != nil {
		return firstRunRefusal(e)
	}
	if e = firstrun.Remove(data); e != nil {
		return errors.New("first_run_unavailable")
	}
	return nil
}

// firstRunRefusal keeps the codes the setup page explains and folds every
// other failure into a stable one; the detail stays in the service log.
func firstRunRefusal(e error) error {
	switch code := e.Error(); code {
	case "identity_invalid", "password_blocked", "password_invalid", "password_busy":
		return e
	case "folders_enrollment_unavailable", "folders_enrollment_existing_or_incomplete", "folders_enrollment_incomplete", "folders_enrollment_cancelled", "folders_media_mount_unavailable", "folders_owner_input_unavailable":
		return errors.New("folders_enrollment_unavailable")
	case "folders_owner_required":
		return errors.New("first_run_owner_exists")
	default:
		return errors.New("first_run_unavailable")
	}
}

// enrollFirstRunFolders hands the new owner's credentials to the offline
// library enrollment through a private input file that lives only for the call.
func enrollFirstRunFolders(ctx context.Context, data, policyPath, storage, username, password string) error {
	policy, e := core.LoadLocalIdentityPolicy(policyPath)
	if e != nil {
		return e
	}
	directory := filepath.Join(data, "first-run-owner-input")
	if e = os.RemoveAll(directory); e != nil {
		return errors.New("folders_owner_input_unavailable")
	}
	defer os.RemoveAll(directory)
	if e = os.Mkdir(directory, 0700); e != nil {
		return errors.New("folders_owner_input_unavailable")
	}
	raw, e := json.Marshal(struct {
		Username string `json:"username"`
		Password string `json:"password"`
	}{username, password})
	if e != nil {
		return errors.New("folders_owner_input_unavailable")
	}
	defer clear(raw)
	input := filepath.Join(directory, "owner-input.json")
	if e = os.WriteFile(input, raw, 0600); e != nil {
		return errors.New("folders_owner_input_unavailable")
	}
	defer os.Remove(input)
	c, e := core.OpenLocalIdentity(filepath.Join(data, "state.json"), policy)
	if e != nil {
		return e
	}
	defer c.Close()
	return c.EnrollOwnedFoldersOnMount(ctx, input, storage, func(core.LocalFolderEnrollmentPlan) bool { return true })
}

// serveFirstRun replaces the management gateway until the first owner is
// enrolled, then returns so the container restarts into normal mode.
func serveFirstRun(ctx context.Context, l net.Listener, data, policyPath, storage, origin string, assets fs.FS, logf func(string, ...any)) error {
	code, e := firstrun.Load(data)
	if e != nil {
		return e
	}
	f, e := server.NewFirstRun(server.FirstRunOptions{Origin: origin, Assets: assets, Claim: func(claim server.FirstRunClaim) error {
		// A claim that started always finishes, even when the browser leaves.
		e := claimFirstRun(context.Background(), data, policyPath, storage, claim)
		if e != nil {
			logf("Happy first run: setup refused (%s).", e)
		}
		return e
	}})
	if e != nil {
		return e
	}
	httpServer := &http.Server{Handler: f, ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 10 * time.Second, WriteTimeout: 30 * time.Second, IdleTimeout: 30 * time.Second, MaxHeaderBytes: 16 << 10, ErrorLog: log.New(io.Discard, "", 0)}
	logf("Happy / 大喜: %s — this instance has no owner yet. Open the address and enter the setup code from this log.", origin)
	logf("Happy first run setup code: %s", code)
	served := make(chan error, 1)
	go func() { served <- httpServer.Serve(l) }()
	select {
	case <-f.Done():
		logf("Happy first run: the first owner is enrolled. The service now restarts into normal mode.")
		stopFirstRun(httpServer)
		return nil
	case <-ctx.Done():
		stopFirstRun(httpServer)
		return nil
	case e := <-served:
		return e
	}
}

func stopFirstRun(httpServer *http.Server) {
	shutdown, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	_ = httpServer.Shutdown(shutdown)
}
