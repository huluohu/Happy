package server

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/go-filesystems/smb"
	"happy.local/happy/internal/core"
)

const (
	smbRetireReceipt = "/api/smb-local/retire/receipt"
	smbRetirePreview = "/api/smb-local/retire/preview"
	smbRetireExecute = "/api/smb-local/retire/execute"
)

const (
	smbDataReceipt = "/api/smb-local/revoke-data-access/receipt"
	smbDataPreview = "/api/smb-local/revoke-data-access/preview"
	smbDataExecute = "/api/smb-local/revoke-data-access/execute"
)

func smbDataFreezePath(path string) bool {
	return path == smbDataPreview || path == smbDataExecute || path == smbDataReceipt
}

type nativeSMBDataFreeze struct {
	freeze, observe func(string) (smb.LocalDataFreezeState, error)
	owner           map[string]string
}

// Optional. Only the enrolled TLS management server can attach the matching
// data controls before serving. Never substitute a transport shutdown.
func (s *Server) ConfigureNativeSMBDataFreeze(freeze, observe func(string) (smb.LocalDataFreezeState, error)) error {
	if !s.requireTLS || s.smbControl == nil || s.smbControl.data != nil || freeze == nil || observe == nil {
		return errors.New("smb_native_profile_invalid")
	}
	s.smbControl.data = &nativeSMBDataFreeze{freeze: freeze, observe: observe, owner: make(map[string]string)}
	return nil
}

type nativeSMBControl struct {
	data       *nativeSMBDataFreeze
	afterPause func(string) (smb.LocalAccountRetirementState, error)
	retire     func(string) (smb.LocalAccountRetirementState, error)
	observe    func(string) (smb.LocalAccountRetirementState, error)
	mu         sync.Mutex
	// Only a successful admission gets a receipt. At most one binding per
	// registered local account, private to the owner of its latest request.
	owner  map[string]string
	budget chan struct{}
}

// Configured once, before serving, only alongside a managed TLS listener.
// Standalone SMB and status-only installations do not gain a write surface.
func (s *Server) ConfigureNativeSMBRetirement(retire, observe func(string) (smb.LocalAccountRetirementState, error)) error {
	if !s.requireTLS || retire == nil || observe == nil || s.nativeSMBStatus == nil || s.smbControl != nil {
		return errors.New("smb_native_profile_invalid")
	}
	s.smbControl = &nativeSMBControl{retire: retire, observe: observe, owner: make(map[string]string), budget: make(chan struct{}, 2)}
	return nil
}

// ConfigureNativeSMBAfterPause is wired only for the same dedicated
// server that owns both the pause and ordinary retirement callbacks.
func (s *Server) ConfigureNativeSMBAfterPause(retire func(string) (smb.LocalAccountRetirementState, error)) error {
	c := s.smbControl
	if !s.requireTLS || c == nil || c.data == nil || c.afterPause != nil || retire == nil {
		return errors.New("smb_native_profile_invalid")
	}
	c.afterPause = retire
	return nil
}

// Caller holds c.mu. Do not discover pauses submitted by another owner.
// The server checks its own admission fence again at actual submission.
func (c *nativeSMBControl) pausedLocked(account, owner string) bool {
	if c.afterPause == nil || c.data == nil || owner == "" || c.data.owner[account] != owner {
		return false
	}
	state, err := c.data.observe(account)
	return err == nil && state == smb.LocalDataFreezeSettled
}

func (s *Server) smbRetirementOwner(r *http.Request) (core.Principal, bool) {
	p, ok := s.webdavManagementPrincipal(r)
	return p, ok && p.Role == "owner" && !p.Scoped && writeCapability(p) && s.gateway.CheckMCPGrantOwner(p) == nil
}

// No account registry or credentials are returned. A review is scoped to a
// single running management instance, enrolled owner, login and exact name.
func (s *Server) smbReview(p core.Principal, account, expiry string, dataOnly, afterPause bool) string {
	mac := hmac.New(sha256.New, s.stampKey[:])
	scope := "smb-retire-until-restart-v1:"
	if dataOnly {
		scope = "smb-revoke-data-until-restart-v1:"
	} else if afterPause {
		scope = "smb-retire-after-pause-until-restart-v1:"
	}
	io.WriteString(mac, scope+s.ownerStamp(p)+":"+s.sessionStamp(p)+":"+account+":"+expiry)
	return expiry + "." + hex.EncodeToString(mac.Sum(nil))
}

func (s *Server) serveSMBRetirement(w http.ResponseWriter, r *http.Request) {
	reject := func(code int) { fileServerProblem(w, code, "smb_retirement_unavailable") }
	c := s.smbControl
	dataOnly := smbDataFreezePath(r.URL.Path)
	if c == nil || (dataOnly && c.data == nil) || !s.requireTLS || r.TLS == nil {
		reject(404)
		return
	}
	if r.Method != http.MethodPost {
		reject(405)
		return
	}
	if r.RequestURI != r.URL.Path || r.URL.RawPath != "" || r.URL.ForceQuery || r.URL.RawQuery != "" {
		reject(400)
		return
	}
	if site := r.Header.Values("Sec-Fetch-Site"); len(site) > 1 || len(site) == 1 && site[0] != "same-origin" && site[0] != "none" {
		reject(403)
		return
	}
	if _, ok := s.smbRetirementOwner(r); !ok {
		reject(403)
		return
	}
	if media := r.Header.Values("Content-Type"); len(media) != 1 || !fileInitializeMedia.MatchString(media[0]) || fileInitHeaderPresent(r.Header, "Content-Encoding") {
		reject(415)
		return
	}
	if r.ContentLength < 1 || r.ContentLength > 512 || len(r.TransferEncoding) != 0 || len(r.Trailer) != 0 || fileInitHeaderPresent(r.Header, "Trailer") || fileInitHeaderPresent(r.Header, "Range") || fileInitHeaderPresent(r.Header, "If-Range") {
		reject(400)
		return
	}
	select {
	case c.budget <- struct{}{}:
		defer func() { <-c.budget }()
	default:
		reject(429)
		return
	}
	rc := http.NewResponseController(w)
	bound := time.Now().Add(5 * time.Second)
	if rc.SetReadDeadline(bound) != nil {
		reject(503)
		return
	}
	defer rc.SetReadDeadline(time.Time{})
	raw, err := io.ReadAll(io.LimitReader(r.Body, 513))
	defer clear(raw)
	if err != nil || int64(len(raw)) != r.ContentLength || len(r.Trailer) != 0 || r.Context().Err() != nil || !time.Now().Before(bound) {
		reject(400)
		return
	}
	p, ok := s.smbRetirementOwner(r)
	if !ok {
		reject(403)
		return
	}
	// An encrypted late frame after session removal can disconnect a
	// shared transport. Hard retirement requires a reviewed dedicated
	// runtime at every step, including execution of an earlier review.
	if status := s.nativeSMBStatus(); !status.Enabled || !status.Listening || (!dataOnly && !status.DedicatedAccountTransports) {
		reject(409)
		return
	}
	now := time.Now().Unix()
	if r.URL.Path == smbRetirePreview || r.URL.Path == smbRetireReceipt || r.URL.Path == smbDataPreview || r.URL.Path == smbDataReceipt {
		var input struct {
			Account string `json:"account"`
		}
		if !decodeWebDAVControl(raw, &input) || !core.ValidNativeSMBAccount(input.Account) {
			reject(400)
			return
		}
		if r.URL.Path == smbDataReceipt {
			c.dataResult(w, input.Account, s.ownerStamp(p), false, nil)
			return
		}
		if r.URL.Path == smbRetireReceipt {
			// No fallthrough to preview or execute, including on unknown outcome.
			state, err := c.receipt(input.Account, s.ownerStamp(p))
			if err != nil {
				reject(409)
				return
			}
			writeRetirementState(w, state, false)
			return
		}
		afterPause := false
		if !dataOnly && c.afterPause != nil {
			owner := s.ownerStamp(p)
			c.mu.Lock()
			afterPause = c.pausedLocked(input.Account, owner)
			c.mu.Unlock()
		}
		review := s.smbReview(p, input.Account, strconv.FormatInt(now+60, 10), dataOnly, afterPause)
		if afterPause {
			review = "after-pause." + review
		}
		fileServerJSON(w, 200, map[string]string{"review": review})
		return
	}
	afterPause := false
	var input struct {
		Account             string `json:"account"`
		Review              string `json:"review"`
		ConfirmUntilRestart bool   `json:"confirmUntilRestart"`
	}
	if dataOnly {
		var selected struct {
			Account                     string `json:"account"`
			Review                      string `json:"review"`
			ConfirmDataOnlyUntilRestart bool   `json:"confirmDataOnlyUntilRestart"`
		}
		if r.URL.Path != smbDataExecute || !decodeWebDAVControl(raw, &selected) || !selected.ConfirmDataOnlyUntilRestart || !core.ValidNativeSMBAccount(selected.Account) {
			reject(400)
			return
		}
		input.Account, input.Review = selected.Account, selected.Review
	} else if r.URL.Path != smbRetireExecute {
		reject(400)
		return
	} else if !decodeWebDAVControl(raw, &input) {
		var upgraded struct {
			Account string `json:"account"`
			Review  string `json:"review"`
			Confirm bool   `json:"confirmAfterPauseUntilRestart"`
		}
		if !decodeWebDAVControl(raw, &upgraded) || !upgraded.Confirm || !core.ValidNativeSMBAccount(upgraded.Account) || !strings.HasPrefix(upgraded.Review, "after-pause.") {
			reject(400)
			return
		}
		input.Account = upgraded.Account
		input.Review = strings.TrimPrefix(upgraded.Review, "after-pause.")
		afterPause = true
	} else if !input.ConfirmUntilRestart || !core.ValidNativeSMBAccount(input.Account) {
		reject(400)
		return
	}
	expiry, _, found := strings.Cut(input.Review, ".")
	until, err := strconv.ParseInt(expiry, 10, 64)
	if !found || err != nil || until <= now || until > now+60 || !hmac.Equal([]byte(input.Review), []byte(s.smbReview(p, input.Account, expiry, dataOnly, afterPause))) {
		reject(400)
		return
	}
	if r.Context().Err() != nil {
		reject(409)
		return
	}
	// The common control lock can outlive an otherwise-valid HTTPS
	// review. Check again at actual dispatch, never enqueue a detached
	// management authorization or rely on a previously observed listener.
	live := func() bool {
		if r.Context().Err() != nil || time.Now().Unix() >= until {
			return false
		}
		current, ok := s.smbRetirementOwner(r)
		if !ok || !hmac.Equal([]byte(input.Review), []byte(s.smbReview(current, input.Account, expiry, dataOnly, afterPause))) {
			return false
		}
		status := s.nativeSMBStatus()
		return status.Enabled && status.Listening && (dataOnly || status.DedicatedAccountTransports)
	}
	if dataOnly {
		c.dataResult(w, input.Account, s.ownerStamp(p), true, live)
		return
	}
	state, err := c.submit(input.Account, s.ownerStamp(p), afterPause, live)
	if err == errSMBPauseReviewRequired {
		fileServerProblem(w, 409, "smb_retirement_pause_review_required")
		return
	}
	if err != nil {
		slog.Warn("smb.account.retirement", "state", "unavailable")
		reject(409)
		return
	}
	writeRetirementState(w, state, true)
}

var errSMBPauseReviewRequired = errors.New("smb_retirement_pause_review_required")

func (c *nativeSMBControl) submit(account, owner string, afterPause bool, live func() bool) (smb.LocalAccountRetirementState, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	// A different tab may have finished pausing this account after
	// ordinary review. Only identify a refusal before the first hard
	// submission. A previous admission still requires its own receipt.
	if !afterPause && c.owner[account] == "" && c.pausedLocked(account, owner) {
		return 0, errSMBPauseReviewRequired
	}
	submit := c.retire
	if afterPause {
		if !c.pausedLocked(account, owner) {
			return 0, smb.ErrLocalRetirementUnavailable
		}
		submit = c.afterPause
	}
	if live == nil || !live() {
		return 0, smb.ErrLocalRetirementUnavailable
	}
	state, err := submit(account)
	if err == nil {
		c.owner[account] = owner
	}
	return state, err
}

func (c *nativeSMBControl) receipt(account, owner string) (smb.LocalAccountRetirementState, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if owner == "" || c.owner[account] != owner {
		return 0, smb.ErrLocalRetirementUnavailable
	}
	return c.observe(account)
}

func writeRetirementState(w http.ResponseWriter, state smb.LocalAccountRetirementState, submitted bool) {
	code, word := 202, "pending"
	switch state {
	case smb.LocalAccountRetirementPending:
	case smb.LocalAccountRetirementRetryRequired:
		word = "retry"
	case smb.LocalAccountRetirementSettled:
		code, word = 200, "settled"
	default:
		fileServerProblem(w, 503, "smb_retirement_unavailable")
		return
	}
	// Never log account names, review material or credential paths.
	if submitted {
		slog.Info("smb.account.retirement", "state", word, "scope", "until-restart")
	}
	fileServerJSON(w, code, struct {
		State        string `json:"state"`
		UntilRestart bool   `json:"untilRestart"`
	}{word, true})
}

// Keep admissions and observations serialized with hard retirement, but
// never share receipt ownership or interpret a freeze as transport closure.
func (c *nativeSMBControl) dataResult(w http.ResponseWriter, account, owner string, submit bool, live func() bool) {
	c.mu.Lock()
	d := c.data
	var state smb.LocalDataFreezeState
	var err error
	if submit && (live == nil || !live()) {
		err = smb.ErrLocalRetirementUnavailable
	} else if submit && c.afterPause != nil && d.owner[account] != "" && d.owner[account] != owner {
		// Re-submitting an already fenced account cannot transfer the
		// original owner's eligibility for a different operation.
		err = smb.ErrLocalRetirementUnavailable
	} else if submit {
		state, err = d.freeze(account)
		if err == nil {
			d.owner[account] = owner
		}
	} else if owner != "" && d.owner[account] == owner {
		state, err = d.observe(account)
	} else {
		err = smb.ErrLocalRetirementUnavailable
	}
	c.mu.Unlock()
	if err != nil {
		fileServerProblem(w, 409, "smb_data_freeze_unavailable")
		return
	}
	code, word := 202, "pending"
	switch state {
	case smb.LocalDataFreezePending:
	case smb.LocalDataFreezeRetryRequired:
		word = "retry"
	case smb.LocalDataFreezeSettled:
		code, word = 200, "settled"
	default:
		fileServerProblem(w, 503, "smb_data_freeze_unavailable")
		return
	}
	if submit {
		slog.Info("smb.account.data-freeze", "state", word, "scope", "until-restart")
	}
	fileServerJSON(w, code, struct {
		State        string `json:"state"`
		UntilRestart bool   `json:"untilRestart"`
		Operation    string `json:"operation"`
	}{word, true, "revoke-data-access"})
}
