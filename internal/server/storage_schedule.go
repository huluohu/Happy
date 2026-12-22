package server

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"net/http"
	"slices"
	"strings"
	"time"

	"happy.local/happy/internal/cloudstorage"
	"happy.local/happy/internal/core"
	fb "happy.local/happy/internal/filebrowser"
	"happy.local/happy/internal/onedrive"
)

const storageScheduleInterval = 5 * time.Minute
const oneDrivePairSchedule = "onedrive-pair"
const quarkPairSchedule = "quark-owned-pair"
const quarkUploadSchedule = "quark-owned-outbound"
const reference115PairSchedule = "115-pair"
const reference115UploadSchedule = "115-upload"
const alipanUploadSchedule = "alipan-upload"

func storagePaired(provider string) bool {
	return provider == oneDrivePairSchedule || provider == quarkPairSchedule || provider == baiduPairSchedule ||
		isReference115Pair(provider) || isAlipanPair(provider)
}

// The one-way upload tasks of the two reference write channels share the
// admission, saved choice, receipts and stop review of their pair task. Only
// the round differs: it plans no import.
func isReference115Pair(provider string) bool {
	return provider == reference115PairSchedule || provider == reference115UploadSchedule
}

func isAlipanPair(provider string) bool {
	return provider == alipanPairSchedule || provider == alipanUploadSchedule
}

func uploadOnlySchedule(provider string) bool {
	return provider == reference115UploadSchedule || provider == alipanUploadSchedule
}

type storageScheduleInput struct {
	SourceFolder  string           `json:"sourceFolder"`
	Destination   cloudBatchTarget `json:"destination"`
	Confirm       bool             `json:"confirm"`
	Preset        string           `json:"-"`
	ReviewedGrant string           `json:"-"`
}

// One pending review under storageScheduleMu. Neither the browser's
// selector nor this transient account comparison can resume a job.
type baiduScheduledWriteScope struct {
	session, grant          [32]byte
	actor, epoch, direction string
	authVersion             uint64
	remote                  string
	local                   cloudBatchTarget
	media                   baiduPairPlacement
}

type baiduScheduledWriteReview struct {
	scope    baiduScheduledWriteScope
	id       string
	account  string
	until    time.Time
	reserved bool
}

func (v *baiduScheduledWriteReview) matches(scope baiduScheduledWriteScope, id string, now time.Time) bool {
	return v != nil && !v.reserved && len(id) == 48 && id == v.id && v.scope == scope && now.Before(v.until)
}

// The reviewed identifier is the digest of a browser-visible grant ID,
// not an access credential or new authorization. A zero fingerprint is
// never an acceptable binding for a saved pair.
func matchesReviewedBaiduGrant(bound [32]byte, reviewed string) bool {
	return matchesBaiduGrantReview("happy:baidu:saved-pair-start:v1\x00", bound, reviewed)
}

func matchesBaiduGrantReview(domain string, bound [32]byte, reviewed string) bool {
	if bound == ([32]byte{}) {
		return false
	}
	wire := sha256.New()
	wire.Write([]byte(domain))
	wire.Write(bound[:])
	return hex.EncodeToString(wire.Sum(nil)) == reviewed
}

type storageSchedulePairRow struct {
	Name      string `json:"name"`
	Direction string `json:"direction"`
	State     string `json:"state"`
}

type storageScheduleStatus struct {
	PairRows      []storageSchedulePairRow              `json:"pairRows,omitempty"`
	Rows          []cloudstorage.QuarkOwnedUploadResult `json:"rows,omitempty"`
	Active        bool                                  `json:"active"`
	State         string                                `json:"state"`
	Source        string                                `json:"source,omitempty"`
	Target        string                                `json:"destination,omitempty"`
	Rounds        int                                   `json:"rounds"`
	Copied        int                                   `json:"copied"`
	TotalCopied   int                                   `json:"totalCopied,omitempty"`
	Uploaded      int                                   `json:"uploaded"`
	Imported      int                                   `json:"imported"`
	TotalUploaded int                                   `json:"totalUploaded"`
	TotalImported int                                   `json:"totalImported"`
	Kept          int                                   `json:"kept"`
	Skipped       int                                   `json:"skipped"`
	Next          *time.Time                            `json:"next,omitempty"`
	WindowEnds    *time.Time                            `json:"windowEnds,omitempty"`

	CheckUploadName               string `json:"checkUploadName,omitempty"`
	CheckUploadReceiptRevision    string `json:"checkUploadReceiptRevision,omitempty"`
	Official115Job                string `json:"official115Job,omitempty"`
	Official115CheckImportName    string `json:"official115CheckImportName,omitempty"`
	OfficialAlipanCheckImportName string `json:"officialAlipanCheckImportName,omitempty"`
	officialInboundImportAttempt  *officialInboundImportAttempt
	Official115ReadRevision       string `json:"official115ReadRevision,omitempty"`
	OfficialAlipanJob             string `json:"officialAlipanJob,omitempty"`
	OfficialAlipanReadRevision    string `json:"officialAlipanReadRevision,omitempty"`
	StopJob                       string `json:"stopJob,omitempty"`
	PresetLocked                  bool   `json:"presetLocked,omitempty"`
	baiduPairProof                cloudstorage.BaiduFileDigest
	AlipanReceiptRevision         string `json:"alipanReceiptRevision,omitempty"`
	alipanProof                   cloudstorage.AlipanPairProof
}

type scheduledAlipanBinder interface {
	BindAlipanPairSchedule(context.Context, string, string) (*cloudstorage.AlipanPairSource, error)
}
type scheduled115Binder interface {
	Bind115PairSchedule(string, string) (*cloudstorage.Reference115PairSource, error)
}
type scheduledPresetAccount interface {
	Active() bool
	PresetAccount(context.Context) (string, error)
}

type scheduledStorageSource interface {
	scheduledSourceBinding
	Guard(context.Context, func() bool) context.Context
	List(context.Context) ([]cloudstorage.Entry, error)
	Read(context.Context, cloudstorage.Entry) (cloudstorage.Download, error)
}
type scheduledBaiduBinder interface {
	BindBaiduScheduledSource(string, string) (*cloudstorage.BaiduScheduledSource, error)
}
type scheduledBaiduUploadBinder interface {
	BindBaiduScheduledUpload(string, string) (*cloudstorage.BaiduScheduledSource, error)
}
type storageScheduleJob struct {
	provider    string
	owner       core.Principal
	source      scheduledSourceBinding
	localParent string
	localName   string           // bound display name; changed folders stop before transfer
	target      cloudBatchTarget // exclusively used by the worker after admission
	cancel      context.CancelFunc
	done        chan struct{}
	status      storageScheduleStatus // all access under storageScheduleMu

	alipanJobRevision      string
	official115Observation string // original local enrollment, private to the active job

	// Baidu and official 115 share only this local placement guard, not receipts.
	baiduPairMedia baiduPairPlacement // private to this run; released with the source

	// Kept after source is cleared; it does not authorize provider access.
	baiduReceiptLibrary      core.BaiduScheduleLibrary
	baiduGrantFingerprint    [32]byte
	baiduPairPresetID        string                               // immutable original preset; empty for an unsaved pair
	baiduPairReceiptRevision string                               // opaque identity of this job, not an authorization
	baiduPairReceiptAccount  cloudstorage.BaiduPairReceiptAccount // explicit upload or unsaved pair; no lease or provider credentials
}

func (s *Server) storageScheduleAuthority(p core.Principal) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, active := range s.sessions {
		if active.principal.Session == p.Session && p.Session != "" &&
			active.principal.Actor == p.Actor && time.Now().Before(active.expires) {
			i, e := s.gateway.CurrentIdentity(p)
			return e == nil && i.Kind == "local-account" && i.Role == "owner" && !i.Scoped
		}
	}
	return false
}

// Only one unsettled upload can support a scoped, read-only comparison.
// The historical rows remain visible even when no action is allowed.
func baiduTerminalPairCheckName(state storageScheduleStatus) string {
	if state.State != "check-remote" || state.Active || state.PresetLocked {
		return ""
	}
	var name string
	for _, row := range state.PairRows {
		if row.Direction != "upload" || row.State != "unknown" {
			continue
		}
		if row.Name == "" || name != "" || row.Name != state.baiduPairProof.Name ||
			state.baiduPairProof.Size < 1 || len(state.baiduPairProof.SHA256) != 64 {
			return ""
		}
		name = row.Name
	}
	return name
}

func readBaiduPairReceiptRevision(random io.Reader) (string, error) {
	var opaque [24]byte
	if _, err := io.ReadFull(random, opaque[:]); err != nil {
		return "", err
	}
	return hex.EncodeToString(opaque[:]), nil
}

var errOfficial115Library = errors.New("official115_review_changed")
var errBaiduListingChanged = errors.New("baidu_schedule_review_changed")
var errBaiduPairMedia = errors.New("baidu_pair_media_unavailable")

// The observation comes from the exact owner-session listing, never
// from a fresh status poll or a job opened after a library replacement.
func sameBaiduListing(a fb.Access, expected string) bool {
	listed, ok := a.(interface{ FolderObservation() string })
	return ok && len(expected) == 64 && listed.FolderObservation() == expected
}

// An observed zero scope is an ordinary library, never a fallback for
// missing mounted-media evidence. Only admission can set the original scope.
type baiduPairPlacement struct {
	observed bool
	scope    core.MountedFolderMediaReviewScope
	library  core.BaiduScheduleLibrary
}

func (p *baiduPairPlacement) observe(current core.MountedFolderMediaReviewScope, err error) error {
	if err != nil {
		var local *fb.Error
		if errors.As(err, &local) && local.Code != "files_storage_unavailable" {
			return err
		}
		return errBaiduPairMedia
	}
	if p.observed && p.scope != current {
		return errBaiduPairMedia
	}
	if !p.observed {
		p.scope, p.observed = current, true
	}
	return nil
}

func (p *baiduPairPlacement) observeBaidu(scope core.MountedFolderMediaReviewScope, library core.BaiduScheduleLibrary, err error) error {
	if err != nil {
		return p.observe(scope, err)
	}
	if library == (core.BaiduScheduleLibrary{}) || p.observed && p.library != library {
		return errBaiduPairMedia
	}
	if err := p.observe(scope, nil); err != nil {
		return err
	}
	p.library = library
	return nil
}

// Inbound scans and commits reopen the library independently. Neither
// callback may adopt a new placement, even with identical catalog revisions.
func (p baiduPairPlacement) verifyInbound(current core.MountedFolderMediaReviewScope, err error) error {
	if !p.observed || p.observe(current, err) != nil {
		return errBaiduPairMedia
	}
	return nil
}

func pairAdmissionProblem(w http.ResponseWriter, err error) {
	if errors.Is(err, errBaiduPairMedia) {
		problem(w, http.StatusServiceUnavailable, "baidu_pair_media_unavailable")
		return
	}
	fileInitializationProblem(w, err)
}

func (s *Server) scheduledBaiduConnection(session string) regionalStorageProvider {
	if published := s.regionalStorage["baidu"]; published != nil {
		return published
	}
	if slot := s.containerBaidu; slot != nil {
		if active := slot.get(session); active != nil && active.access == baiduContainerSync {
			return active.provider
		}
	}
	return nil
}

func (s *Server) storageScheduleRoute(w http.ResponseWriter, r *http.Request, p core.Principal, provider string) {
	var baidu regionalStorageProvider
	if isBaiduSchedule(provider) {
		baidu = s.scheduledBaiduConnection(p.Session)
	}
	if !s.requireTLS || r.TLS == nil || (provider == oneDrivePairSchedule && (s.oneDrive == nil || s.oneDriveUpload == nil)) || (provider == "onedrive" && s.oneDrive == nil) || ((provider == cloudstorage.QuarkOwnedProvider || provider == quarkUploadSchedule || provider == quarkPairSchedule) && s.regionalStorage[cloudstorage.QuarkOwnedProvider] == nil) || (isReference115Pair(provider) && s.regionalStorage[cloudstorage.Reference115Provider] == nil) || (isAlipanPair(provider) && s.regionalStorage["alipan-reference"] == nil) || (isBaiduSchedule(provider) && baidu == nil) {
		problem(w, 404, "cloud_storage_unavailable")
		return
	}
	if r.URL.RawPath != "" || r.URL.RawQuery != "" || r.URL.ForceQuery || len(r.TransferEncoding) != 0 || r.Header.Get("Content-Encoding") != "" || len(r.Trailer) != 0 {
		problem(w, 400, "invalid_input")
		return
	}
	if len(r.Header.Values("X-Happy-Session")) != 1 || !s.trackedSessionMatches(r, p) {
		problem(w, 401, "unauthorized")
		return
	}
	if st := s.runningBuildAuthority(r, p); st != 200 {
		problem(w, st, "cloud_storage_owner_required")
		return
	}
	switch r.URL.Path[strings.LastIndexByte(r.URL.Path, '/')+1:] {
	case "check-import":
		if !officialInboundSchedule(provider) {
			problem(w, 404, "not_found")
			return
		}
		s.checkOfficialInboundScheduledImport(w, r, p, provider)
	case "check":
		if !isAlipanPair(provider) {
			problem(w, 404, "not_found")
			return
		}
		s.checkAlipanScheduledReceipt(w, r, p)
	case "status":
		if r.Method != "GET" || r.ContentLength != 0 {
			problem(w, 405, "method")
			return
		}
		if isBaiduSchedule(provider) || officialInboundSchedule(provider) {
			w.Header().Set("Cache-Control", "no-store")
		}
		s.storageScheduleMu.Lock()
		state := storageScheduleStatus{State: "idle"}
		var original [32]byte
		var receiptJob *storageScheduleJob
		if j := s.storageSchedule; j != nil && j.owner.Session == p.Session && j.provider == provider &&
			(!officialInboundSchedule(provider) || sameBaiduScheduleOwner(j, p)) {
			state = j.status
			if isBaiduSchedule(provider) {
				state.StopJob = baiduStopJob(j, p, provider)
			}
			original = j.baiduGrantFingerprint
			if officialInboundSchedule(provider) && !s.storageScheduleClosing && !state.Active &&
				state.State == "check-local" && state.officialInboundImportAttempt != nil {
				select {
				case <-j.done:
					if provider == cloudstorage.Official115Provider {
						state.Official115CheckImportName = state.officialInboundImportAttempt.item.Name
					} else {
						state.OfficialAlipanCheckImportName = state.officialInboundImportAttempt.item.Name
					}
				default:
				}
			}
			if isAlipanPair(provider) && !s.storageScheduleClosing && alipanHeldUpload(j, p) != "" {
				state.AlipanReceiptRevision = j.alipanJobRevision
			}
			if provider == baiduPairSchedule || provider == baiduUploadSchedule {
				state.CheckUploadName = ""
				state.CheckUploadReceiptRevision = ""
				select {
				case <-j.done:
					state.CheckUploadName = j.baiduTerminalCheckName()
					receiptJob = j
				default:
					state.PresetLocked = provider == baiduPairSchedule
				}
			}
		}
		s.storageScheduleMu.Unlock()
		if provider == cloudstorage.Official115Provider && state.Official115Job != "" {
			// Keep counts visible to the original local owner after expiry,
			// but don't return the approval selector to a replacement grant.
			c := s.regionalProvider(provider)
			if c == nil || c.Status(p.Session).Official115ReadRevision != state.Official115ReadRevision {
				state.Official115ReadRevision = ""
				state.Official115CheckImportName = ""
			}
		}
		if provider == cloudstorage.OfficialAlipanProvider && state.OfficialAlipanJob != "" {
			c := s.regionalProvider(provider)
			if c == nil || c.Status(p.Session).OfficialAlipanReadRevision != state.OfficialAlipanReadRevision {
				state.OfficialAlipanReadRevision = ""
				state.OfficialAlipanCheckImportName = ""
			}
		}
		// The worker discards its source at drain. Compare only the original
		// lease fingerprint and never expose a stale action for a new grant,
		// even if the textual directory path is identical.
		if state.CheckUploadName != "" {
			connection := baidu
			if (provider != baiduUploadSchedule && provider != baiduPairSchedule) || connection == nil || original == ([32]byte{}) {
				state.CheckUploadName = ""
			} else if current := connection.Status(p.Session); !current.Connected || current.Folder != state.Target ||
				len(current.BaiduGrantID) != 43 || sha256.Sum256([]byte(current.BaiduGrantID)) != original {
				state.CheckUploadName = ""
			}
		}
		if state.CheckUploadName != "" && receiptJob != nil {
			if receiptJob.baiduPairReceiptRevision == "" {
				state.CheckUploadName = ""
			} else if err := s.checkBaiduReceipt(r.Context(), p, receiptJob); err != nil {
				// A concurrent folder read is not evidence of a new receipt.
				// Do not send a partial success that retires a fresh review.
				if fb.ErrorCode(err) == "files_busy" && r.Context().Err() == nil {
					problem(w, http.StatusConflict, "cloud_storage_busy")
					return
				}
				state.CheckUploadName = ""
			} else {
				state.CheckUploadReceiptRevision = receiptJob.baiduPairReceiptRevision
			}
		}
		write(w, 200, state)
	case "stop":
		if r.Method != "POST" {
			problem(w, 405, "method")
			return
		}
		if isBaiduSchedule(provider) {
			s.stopBaiduJob(w, r, p, provider)
			return
		}
		var reviewed string
		if officialInboundSchedule(provider) {
			var stop struct {
				Job *string `json:"job"`
			}
			if !decodeFrontendTLS(w, r, &stop) {
				return
			}
			if provider == cloudstorage.OfficialAlipanProvider && stop.Job == nil {
				problem(w, 400, "invalid_input")
				return
			}
			if stop.Job != nil {
				if len(*stop.Job) != 48 {
					problem(w, 400, "invalid_input")
					return
				}
				reviewed = *stop.Job
			}
		} else {
			var empty struct{}
			if !decodeFrontendTLS(w, r, &empty) {
				return
			}
		}
		if !s.stopReviewedStorageSchedule(r.Context(), p, provider, reviewed) {
			problem(w, 409, "cloud_storage_busy")
			return
		}
		write(w, 200, map[string]bool{"stopped": true})
	case "review", "start":
		review := strings.HasSuffix(r.URL.Path, "/review")
		baiduWrite := provider == baiduPairSchedule || provider == baiduUploadSchedule
		if review && !baiduWrite {
			problem(w, 404, "not_found")
			return
		}
		s.storageScheduleMu.Lock()
		closing := s.storageScheduleClosing
		s.storageScheduleMu.Unlock()
		if closing {
			problem(w, 503, "cloud_storage_shutting_down")
			return
		}
		if r.Method != "POST" {
			problem(w, 405, "method")
			return
		}
		var in storageScheduleInput
		var read115Revision, previous115Job, local115Observation string
		var accountReview, listedObservation string
		var previous *storageScheduleJob
		var ticket *baiduScheduledWriteReview
		var pending *baiduScheduledWriteReview
		var reviewEpoch uint64
		if baiduWrite {
			var out struct {
				Remote           string           `json:"remoteFolder"`
				Local            cloudBatchTarget `json:"localSource"`
				Confirm          bool             `json:"confirm"`
				Preset           string           `json:"presetId,omitempty"`
				ReviewedGrant    string           `json:"reviewedGrant"`
				AccountReview    *string          `json:"accountReview,omitempty"`
				LocalObservation *string          `json:"localObservation,omitempty"`
			}
			if !decodeFrontendTLS(w, r, &out) {
				return
			}
			if review && out.Preset != "" || (review || out.Preset != "") && out.AccountReview != nil || !review && out.LocalObservation != nil {
				problem(w, 400, "invalid_input")
				return
			}
			if out.LocalObservation != nil {
				listedObservation = *out.LocalObservation
			}
			if out.AccountReview != nil {
				accountReview = *out.AccountReview
			}
			in = storageScheduleInput{SourceFolder: out.Remote, Destination: out.Local, Confirm: out.Confirm, Preset: out.Preset, ReviewedGrant: out.ReviewedGrant}
		} else if provider == quarkUploadSchedule || storagePaired(provider) {
			var out struct {
				Remote        string           `json:"remoteFolder"`
				Local         cloudBatchTarget `json:"localSource"`
				Confirm       bool             `json:"confirm"`
				Preset        string           `json:"presetId,omitempty"`
				ReviewedGrant string           `json:"reviewedGrant,omitempty"`
			}
			if !decodeFrontendTLS(w, r, &out) {
				return
			}
			in = storageScheduleInput{SourceFolder: out.Remote, Destination: out.Local, Confirm: out.Confirm, Preset: out.Preset, ReviewedGrant: out.ReviewedGrant}
		} else if officialInboundSchedule(provider) {
			var inbound struct {
				SourceFolder     string           `json:"sourceFolder"`
				Destination      cloudBatchTarget `json:"destination"`
				Confirm          bool             `json:"confirm"`
				ReadRevision     string           `json:"readRevision"`
				PreviousJob      *string          `json:"previousJob,omitempty"`
				LocalObservation string           `json:"localObservation"`
			}
			if !decodeFrontendTLS(w, r, &inbound) {
				return
			}
			read115Revision = inbound.ReadRevision
			local115Observation = inbound.LocalObservation
			if provider == cloudstorage.OfficialAlipanProvider && inbound.PreviousJob == nil {
				problem(w, 400, "invalid_input")
				return
			}
			if inbound.PreviousJob != nil {
				previous115Job = *inbound.PreviousJob
				if previous115Job != "idle" && len(previous115Job) != 48 {
					problem(w, 400, "invalid_input")
					return
				}
			}
			in = storageScheduleInput{SourceFolder: inbound.SourceFolder, Destination: inbound.Destination, Confirm: inbound.Confirm}
		} else if provider == "baidu" {
			var inbound struct {
				SourceFolder     string           `json:"sourceFolder"`
				Destination      cloudBatchTarget `json:"destination"`
				Confirm          bool             `json:"confirm"`
				LocalObservation string           `json:"localObservation"`
				ReviewedGrant    string           `json:"reviewedGrant"`
			}
			if !decodeFrontendTLS(w, r, &inbound) {
				return
			}
			listedObservation = inbound.LocalObservation
			in = storageScheduleInput{SourceFolder: inbound.SourceFolder, Destination: inbound.Destination,
				Confirm: inbound.Confirm, ReviewedGrant: inbound.ReviewedGrant}
		} else if !decodeFrontendTLS(w, r, &in) {
			return
		}
		if (in.Preset != "" && ((provider != baiduPairSchedule && !isReference115Pair(provider) && !isAlipanPair(provider)) || len(in.Preset) > 64)) || !in.Confirm || !folderIDWire.MatchString(in.Destination.Parent) || in.Destination.Revision == 0 || in.Destination.Version == 0 || in.Destination.Generation == 0 {
			problem(w, 400, "invalid_input")
			return
		}
		if in.ReviewedGrant != "" && provider != "baidu" && provider != baiduPairSchedule && provider != baiduUploadSchedule {
			problem(w, 400, "invalid_input")
			return
		}
		var receiptRevision string
		var receiptAccount cloudstorage.BaiduPairReceiptAccount
		if officialInboundSchedule(provider) {
			var err error
			if receiptRevision, err = readBaiduPairReceiptRevision(rand.Reader); err != nil {
				problem(w, http.StatusServiceUnavailable, "files_storage_unavailable")
				return
			}
		}
		if isAlipanPair(provider) {
			var err error
			if receiptRevision, err = readBaiduPairReceiptRevision(rand.Reader); err != nil {
				problem(w, http.StatusServiceUnavailable, "alipan_receipt_unavailable")
				return
			}
		}
		if isBaiduSchedule(provider) {
			// An unavailable selector must not start a job. Read it before
			// acquiring schedule locks, contacting the provider or making a timer.
			var err error
			if receiptRevision, err = readBaiduPairReceiptRevision(rand.Reader); err != nil {
				problem(w, http.StatusServiceUnavailable, "baidu_recovery_receipt_unavailable")
				return
			}
		}
		if provider == baiduPairSchedule || isReference115Pair(provider) || isAlipanPair(provider) {
			// Serialize admission against replacement/forget so a stale saved
			// choice cannot start while another request changes the preset.
			s.storagePairPresetMu.Lock()
			defer s.storagePairPresetMu.Unlock()
		}
		if isAlipanPair(provider) && in.Preset == "" {
			existing, e := s.gateway.StoragePairPreset(r.Context(), p, core.PairPresetAlipan, core.BaiduPresetChange{Action: "read"})
			if e != nil || existing != nil {
				problem(w, 409, "alipan_preset_unavailable")
				return
			}
		}
		var source scheduledSourceBinding
		var grantFingerprint [32]byte
		var media baiduPairPlacement
		var e error
		if provider == cloudstorage.QuarkOwnedProvider || provider == quarkUploadSchedule || provider == quarkPairSchedule {
			q, ok := s.regionalStorage[cloudstorage.QuarkOwnedProvider].(*cloudstorage.QuarkOwnedBrowser)
			if !ok {
				problem(w, 404, "cloud_storage_unavailable")
				return
			}
			if provider == quarkPairSchedule {
				source, e = q.BindQuarkOwnedPairSchedule(p.Session, in.SourceFolder)
			} else if provider == quarkUploadSchedule {
				source, e = q.BindQuarkOwnedOutbound(p.Session, in.SourceFolder)
			} else {
				source, e = q.BindQuarkOwnedSchedule(p.Session, in.SourceFolder)
			}
		} else if isAlipanPair(provider) {
			b, ok := s.regionalStorage["alipan-reference"].(scheduledAlipanBinder)
			if !ok {
				problem(w, 404, "cloud_storage_unavailable")
				return
			}
			source, e = b.BindAlipanPairSchedule(r.Context(), p.Session, in.SourceFolder)
		} else if isReference115Pair(provider) {
			b, ok := s.regionalStorage[cloudstorage.Reference115Provider].(scheduled115Binder)
			if !ok {
				problem(w, 404, "cloud_storage_unavailable")
				return
			}
			source, e = b.Bind115PairSchedule(p.Session, in.SourceFolder)
		} else if provider == baiduUploadSchedule || provider == baiduPairSchedule {
			b, ok := baidu.(scheduledBaiduUploadBinder)
			if !ok {
				problem(w, 404, "cloud_storage_unavailable")
				return
			}
			var bound *cloudstorage.BaiduScheduledSource
			bound, e = b.BindBaiduScheduledUpload(p.Session, in.SourceFolder)
			if e == nil {
				if bound == nil {
					problem(w, 409, "cloud_storage_disconnected")
					return
				}
				grantFingerprint = bound.DirectoryGrantFingerprint()
				if in.Preset == "" {
					// A manually chosen target must not inherit consent for
					// a same-path replacement or a different job direction.
					domain := "happy:baidu:scheduled-pair:v1\x00"
					if provider == baiduUploadSchedule {
						domain = "happy:baidu:scheduled-upload:v1\x00"
					}
					if !matchesBaiduGrantReview(domain, grantFingerprint, in.ReviewedGrant) {
						problem(w, 409, "baidu_schedule_review_changed")
						return
					}
				} else if !matchesReviewedBaiduGrant(grantFingerprint, in.ReviewedGrant) {
					problem(w, 409, "baidu_preset_unavailable")
					return
				}
				// Refuse an unavailable or changed local target before
				// looking up provider identity. The normal checks below
				// still verify the preset and recheck the live target.
				if localErr := s.gateway.WithEnrolledFolderMedia(r.Context(), p, func(v *fb.FolderMedia, a fb.Access) error {
					// Bind the listing the owner actually saw before issuing a
					// ticket. The review and Start already share the full media proof.
					if review && !sameBaiduListing(a, listedObservation) {
						return errBaiduListingChanged
					}
					if err := media.observeBaidu(s.gateway.BaiduScheduleScope(a)); err != nil {
						return err
					}
					_, err := loadCloudBatchTarget(v, a, in.Destination)
					return err
				}); localErr != nil {
					if errors.Is(localErr, errBaiduListingChanged) {
						problem(w, http.StatusConflict, "baidu_schedule_review_changed")
						return
					}
					pairAdmissionProblem(w, localErr)
					return
				}
				if in.Preset != "" {
					// Reject a live but different local selection before
					// requesting provider account metadata. This read is
					// not the final account or media authorization.
					saved, err := s.gateway.BaiduPairPreset(r.Context(), p, core.BaiduPresetChange{Action: "read"})
					if err != nil || saved == nil || saved.ID != in.Preset || saved.Remote != in.SourceFolder ||
						saved.Local.ID != in.Destination.Parent {
						problem(w, 409, "baidu_preset_unavailable")
						return
					}
				}
				if in.Preset == "" {
					scope := baiduScheduledWriteScope{
						session: sha256.Sum256([]byte(p.Session)), grant: grantFingerprint,
						actor: p.Actor, epoch: p.IdentityEpoch, authVersion: p.AuthVersion,
						direction: provider, remote: in.SourceFolder, local: in.Destination, media: media,
					}
					// Reserve a matching Start before a provider read. No lock is
					// held over the lookup. A failed Start cannot reuse its review.
					s.storageScheduleMu.Lock()
					previous, ticket = s.storageSchedule, s.baiduWriteReview
					if review {
						if ticket != nil && ticket.reserved {
							s.storageScheduleMu.Unlock()
							problem(w, 409, "cloud_storage_busy")
							return
						}
						// Guard nil -> reviewed -> consumed -> nil while this lookup is in flight.
						reviewEpoch = s.baiduWriteReviewEpoch
						pending = &baiduScheduledWriteReview{scope: scope, id: receiptRevision}
					} else {
						if !ticket.matches(scope, accountReview, time.Now()) {
							s.storageScheduleMu.Unlock()
							problem(w, 409, "baidu_schedule_account_review_required")
							return
						}
						ticket.reserved = true
						defer func() {
							s.storageScheduleMu.Lock()
							if s.baiduWriteReview == ticket {
								s.baiduWriteReview = nil
							}
							s.storageScheduleMu.Unlock()
						}()
					}
					s.storageScheduleMu.Unlock()
					var key string
					key, e = bound.PresetAccount(r.Context())
					if e == nil {
						if review {
							pending.account = key
						} else if ticket.account != key {
							problem(w, 409, "baidu_schedule_account_changed")
							return
						}
						receiptAccount, e = cloudstorage.NewBaiduPairReceiptAccount(receiptRevision, key)
					}
					if e == nil {
						source, e = bound.WithVerifiedPairAccount(key)
					}
				} else {
					source, e = bound.WithWriteAccount(r.Context())
				}
			}
		} else if officialInboundSchedule(provider) {
			c, ok := s.regionalProvider(provider).(*cloudstorage.BrowserConnection)
			if !ok {
				problem(w, 404, "cloud_storage_unavailable")
				return
			}
			if provider == cloudstorage.OfficialAlipanProvider {
				source, e = c.BindOfficialAlipanScheduledRead(p.Session, in.SourceFolder, read115Revision)
			} else {
				source, e = c.BindOfficial115ScheduledRead(p.Session, in.SourceFolder, read115Revision)
			}
			if e != nil || len(local115Observation) != 64 {
				problem(w, 409, officialInboundReviewChanged(provider))
				return
			}
		} else if provider == "baidu" {
			b, ok := baidu.(scheduledBaiduBinder)
			if !ok {
				problem(w, 404, "cloud_storage_unavailable")
				return
			}
			var bound *cloudstorage.BaiduScheduledSource
			bound, e = b.BindBaiduScheduledSource(p.Session, in.SourceFolder)
			// Compare the captured lease, not a separate status read that may
			// now refer to the same path on a replacement authorization.
			if e == nil && (bound == nil || !matchesBaiduGrantReview("happy:baidu:scheduled-import:v1\x00", bound.DirectoryGrantFingerprint(), in.ReviewedGrant)) {
				problem(w, 409, "baidu_import_review_changed")
				return
			}
			source = bound
		} else if provider == oneDrivePairSchedule {
			source, e = s.oneDriveUpload.BindScheduledPair(p.Actor, p.Session, in.SourceFolder)
		} else {
			source, e = s.oneDrive.BindScheduledSource(p.Actor, p.Session, in.SourceFolder)
		}
		if e != nil {
			problem(w, 409, "cloud_storage_disconnected")
			return
		}
		if in.Preset != "" || isReference115Pair(provider) {
			kind, failure, remote := core.PairPresetBaidu, "baidu_preset_unavailable", in.SourceFolder
			if isReference115Pair(provider) {
				kind, failure = core.PairPresetReference115, "115_preset_unavailable"
			} else if isAlipanPair(provider) {
				kind, failure, remote = core.PairPresetAlipan, "alipan_preset_unavailable", source.Name()
			}
			pinned, ok := source.(scheduledPresetAccount)
			if !ok {
				problem(w, 409, failure)
				return
			}
			key, e := pinned.PresetAccount(r.Context())
			if e != nil {
				problem(w, 409, failure)
				return
			}
			x, e := s.gateway.StoragePairPreset(r.Context(), p, kind, core.BaiduPresetChange{
				Action: "verify", Expected: in.Preset, Remote: remote, Binding: key, Folder: in.Destination.Parent,
				Revision: in.Destination.Revision, Version: in.Destination.Version, Generation: in.Destination.Generation,
			})
			if e != nil || (in.Preset != "" && x == nil) {
				problem(w, 409, failure)
				return
			}
			if provider == baiduPairSchedule {
				bound, ok := source.(*cloudstorage.BaiduScheduledSource)
				if !ok {
					problem(w, 409, failure)
					return
				}
				// Carry the same provider-derived binding the gateway just
				// matched to the saved pair into every later round.
				source, e = bound.WithVerifiedPairAccount(key)
				if e != nil {
					problem(w, 409, failure)
					return
				}
			}
		}
		var dest, parent string
		e = s.gateway.WithEnrolledFolderMedia(r.Context(), p, func(v *fb.FolderMedia, a fb.Access) error {
			if isBaiduSchedule(provider) {
				if provider == "baidu" && !sameBaiduListing(a, listedObservation) {
					return errBaiduListingChanged
				}
				if err := media.observeBaidu(s.gateway.BaiduScheduleScope(a)); err != nil {
					return err
				}
			} else if officialInboundSchedule(provider) {
				if err := media.observe(s.gateway.PairedFolderMediaScope(a)); err != nil {
					return err
				}
			}
			if officialInboundSchedule(provider) && !same115Observation(a, local115Observation) {
				return errOfficial115Library
			}
			f, e := loadCloudBatchTarget(v, a, in.Destination)
			if e == nil {
				dest, parent = f.Current.Name, f.Current.Parent
			}
			return e
		})
		if e != nil {
			if errors.Is(e, errBaiduListingChanged) {
				problem(w, http.StatusConflict, "baidu_import_review_changed")
				return
			}
			if errors.Is(e, errOfficial115Library) {
				problem(w, 409, officialInboundReviewChanged(provider))
				return
			}
			if officialInboundSchedule(provider) && errors.Is(e, errBaiduPairMedia) {
				problem(w, http.StatusServiceUnavailable, "files_storage_unavailable")
				return
			}
			pairAdmissionProblem(w, e)
			return
		}
		if !source.Active() || s.runningBuildAuthority(r, p) != 200 || r.Context().Err() != nil {
			problem(w, 409, "cloud_storage_disconnected")
			return
		}
		s.storageScheduleMu.Lock()
		if s.storageScheduleClosing {
			s.storageScheduleMu.Unlock()
			problem(w, 503, "cloud_storage_shutting_down")
			return
		}
		if j := s.storageSchedule; j != nil {
			select {
			case <-j.done:
			default:
				s.storageScheduleMu.Unlock()
				problem(w, 409, "cloud_storage_busy")
				return
			}
		}
		// A complete run can appear between two inactive polls. Check the
		// reviewed slot under the same lock as publication of the new run.
		if officialInboundSchedule(provider) && previous115Job != "" &&
			previous115Job != officialInboundSlot(s.storageSchedule, p, provider) {
			s.storageScheduleMu.Unlock()
			problem(w, 409, officialInboundReviewChanged(provider))
			return
		}
		// Disconnect may have revoked this lease after the earlier Active
		// check but before the worker acquired the single admission slot.
		if (isBaiduSchedule(provider) || officialInboundSchedule(provider)) && source.Context().Err() != nil {
			s.storageScheduleMu.Unlock()
			problem(w, 409, "cloud_storage_disconnected")
			return
		}
		if baiduWrite && in.Preset == "" {
			// Recheck the slot and the exact review under the publication lock.
			// A late review cannot replace a newer job, review or reserved Start.
			if previous != s.storageSchedule || ticket != s.baiduWriteReview ||
				(review && (reviewEpoch != s.baiduWriteReviewEpoch || ticket != nil && ticket.reserved)) ||
				(!review && (!ticket.reserved || !time.Now().Before(ticket.until))) {
				s.storageScheduleMu.Unlock()
				problem(w, 409, "baidu_schedule_account_review_required")
				return
			}
			if review {
				pending.until = time.Now().Add(2 * time.Minute)
				if bounded, ok := source.(interface{ Deadline() time.Time }); ok && bounded.Deadline().Before(pending.until) {
					pending.until = bounded.Deadline()
				}
				s.baiduWriteReviewEpoch++
				s.baiduWriteReview = pending
				s.storageScheduleMu.Unlock()
				w.Header().Set("Cache-Control", "no-store")
				write(w, 200, map[string]string{"accountReview": pending.id})
				return
			}
		}
		if provider == baiduUploadSchedule || provider == baiduPairSchedule {
			bound, ok := source.(*cloudstorage.BaiduScheduledSource)
			if !ok || !bound.AdmitWriteAccount() {
				s.storageScheduleMu.Unlock()
				problem(w, 409, "baidu_schedule_account_changed")
				return
			}
		}
		ctx, cancel, windowEnds := newStorageScheduleWindow(source, provider)
		from, into := source.Name(), dest
		if provider == quarkUploadSchedule || provider == baiduUploadSchedule || storagePaired(provider) {
			from, into = dest, source.Name()
		}
		j := &storageScheduleJob{provider: provider, owner: p, source: source, target: in.Destination, localName: dest, localParent: parent, cancel: cancel, done: make(chan struct{}),
			status: storageScheduleStatus{Active: true, State: "waiting", Source: from, Target: into, WindowEnds: windowEnds}}
		if officialInboundSchedule(provider) {
			j.official115Observation = local115Observation
			if provider == cloudstorage.OfficialAlipanProvider {
				j.status.OfficialAlipanJob, j.status.OfficialAlipanReadRevision = receiptRevision, read115Revision
			} else {
				j.status.Official115Job, j.status.Official115ReadRevision = receiptRevision, read115Revision
			}
		}
		j.baiduGrantFingerprint = grantFingerprint
		if isAlipanPair(provider) {
			j.alipanJobRevision = receiptRevision
		}
		if provider == baiduPairSchedule {
			j.baiduPairPresetID = in.Preset
		}
		if provider == baiduPairSchedule || provider == baiduUploadSchedule {
			j.baiduPairReceiptAccount = receiptAccount
			j.baiduReceiptLibrary = media.library
		}
		if isBaiduSchedule(provider) || officialInboundSchedule(provider) {
			j.baiduPairMedia = media
		}
		if isBaiduSchedule(provider) {
			j.baiduPairReceiptRevision = receiptRevision
		}
		s.baiduWriteReview = nil
		s.storageSchedule = j
		state := j.status
		s.storageScheduleMu.Unlock()
		go s.runStorageSchedule(ctx, j, s.runStorageScheduleRound)
		write(w, 200, state)
	}
}

// DrainStorageSchedules closes admission, cancels the running round and waits
// until the worker releases its storage references. It is safe to call again
// if the first caller's deadline expires. A provider might still complete a
// request already sent; the upload's existing durable record remains in force.
func (s *Server) DrainStorageSchedules(ctx context.Context) error {
	s.storageScheduleMu.Lock()
	s.storageScheduleClosing = true
	j := s.storageSchedule
	if j == nil {
		s.storageScheduleMu.Unlock()
		return nil
	}
	j.cancel()
	s.storageScheduleMu.Unlock()
	select {
	case <-j.done:
		return nil
	default:
	}
	select {
	case <-j.done:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

// Only a successful compare-and-revoke may reach worker cancellation.
// A fresh lease may already own the slot when the provider returns.
func (s *Server) disconnectBaiduSchedule(ctx context.Context, p core.Principal, disconnect func() bool) (revoked, drained bool) {
	var before <-chan struct{}
	s.storageScheduleMu.Lock()
	if j := s.storageSchedule; sameBaiduScheduleOwner(j, p) && isBaiduSchedule(j.provider) {
		before = j.done
	}
	s.storageScheduleMu.Unlock()

	if ctx.Err() != nil || !disconnect() {
		return false, false
	}

	s.storageScheduleMu.Lock()
	j := s.storageSchedule
	if !sameBaiduScheduleOwner(j, p) || !isBaiduSchedule(j.provider) {
		s.storageScheduleMu.Unlock()
		return true, true
	}
	run := baiduDrainRun{done: j.done, cancel: j.cancel}
	source := j.source
	s.storageScheduleMu.Unlock()
	if source != nil {
		run.lease = source.Context()
	}
	wait, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	return true, drainBaiduRun(wait, before, run)
}

// Caller holds storageScheduleMu. IDs identify receipts, never authority.
func officialInboundSlot(j *storageScheduleJob, p core.Principal, provider string) string {
	if !sameBaiduScheduleOwner(j, p) || j.provider != provider {
		return "idle"
	}
	if provider == cloudstorage.OfficialAlipanProvider {
		return j.status.OfficialAlipanJob
	}
	return j.status.Official115Job
}

func official115Slot(j *storageScheduleJob, p core.Principal) string {
	return officialInboundSlot(j, p, cloudstorage.Official115Provider)
}

func officialInboundReviewChanged(provider string) string {
	if provider == cloudstorage.OfficialAlipanProvider {
		return "alipan_schedule_review_changed"
	}
	return "official115_review_changed"
}

// A late Disconnect only drains the exact old job, never another authorization.
func (s *Server) drainOfficialAlipanInbound(ctx context.Context, p core.Principal, revision string) bool {
	s.storageScheduleMu.Lock()
	j := s.storageSchedule
	matched := sameBaiduScheduleOwner(j, p) && j.provider == cloudstorage.OfficialAlipanProvider &&
		j.status.OfficialAlipanReadRevision == revision
	if matched {
		j.cancel()
	}
	s.storageScheduleMu.Unlock()
	return !matched || awaitStorageScheduleDrain(ctx, j)
}

func (s *Server) stopStorageSchedule(ctx context.Context, session, provider string) bool {
	return s.stopReviewedStorageSchedule(ctx, core.Principal{Session: session}, provider, "")
}

func (s *Server) stopReviewedStorageSchedule(ctx context.Context, p core.Principal, provider, reviewed string) bool {
	s.storageScheduleMu.Lock()
	j := s.storageSchedule
	if reviewed != "" && (!officialInboundSchedule(provider) || len(reviewed) != 48 || officialInboundSlot(j, p, provider) != reviewed) {
		s.storageScheduleMu.Unlock()
		return false
	}
	if j == nil || j.owner.Session != p.Session || j.provider != provider || (!j.status.Active && provider != baiduPairSchedule) {
		s.storageScheduleMu.Unlock()
		return true
	}
	j.cancel()
	s.storageScheduleMu.Unlock()
	if provider == cloudstorage.OfficialAlipanProvider {
		return awaitStorageScheduleDrain(ctx, j)
	}
	select {
	case <-j.done:
		return true
	case <-ctx.Done():
		return false
	}
}

func (s *Server) runStorageSchedule(ctx context.Context, j *storageScheduleJob,
	round func(context.Context, *storageScheduleJob) (storageScheduleStatus, error)) {
	defer close(j.done)
	defer j.cancel()
	defer func() {
		s.storageScheduleMu.Lock()
		j.source = nil
		j.baiduPairMedia = baiduPairPlacement{}
		j.official115Observation = ""
		s.storageScheduleMu.Unlock()
	}()
	set := func(state string, active bool, next *time.Time, result *storageScheduleStatus) {
		s.storageScheduleMu.Lock()
		defer s.storageScheduleMu.Unlock()
		j.status.State, j.status.Active, j.status.Next = state, active, next
		if result != nil {
			// A drained, zero-effect Quark pair can expose pending rows
			// without claiming that another round ran to completion.
			if !((j.provider == quarkPairSchedule || j.provider == oneDrivePairSchedule) && state == "stopped" && result.Copied == 0 && result.Uploaded == 0 && result.Imported == 0) {
				j.status.Rounds++
			}
			j.status.Rows = result.Rows
			j.status.PairRows = result.PairRows
			j.status.CheckUploadName = result.CheckUploadName
			j.status.baiduPairProof = result.baiduPairProof
			j.status.alipanProof = result.alipanProof
			j.status.officialInboundImportAttempt = result.officialInboundImportAttempt
			j.status.Copied, j.status.Kept, j.status.Skipped = result.Copied, result.Kept, result.Skipped
			j.status.Uploaded, j.status.Imported = result.Uploaded, result.Imported
			if j.provider == "baidu" || officialInboundSchedule(j.provider) {
				j.status.TotalCopied += result.Copied
			}
			j.status.TotalUploaded += result.Uploaded
			j.status.TotalImported += result.Imported
		}
	}
	interval := storageScheduleInterval
	if s.storageScheduleInterval > 0 {
		interval = s.storageScheduleInterval
	} // isolated tests only
	for {
		if ctx.Err() != nil || !j.source.Active() || !s.storageScheduleAuthority(j.owner) {
			set("stopped", false, nil, nil)
			return
		}
		set("scanning", true, nil, nil)
		call, stop := context.WithTimeout(ctx, 2*time.Minute)
		result, e := round(call, j)
		stop()
		if errors.Is(e, cloudstorage.ErrBaiduGrant) || errors.Is(e, cloudstorage.Err115Expired) ||
			errors.Is(e, cloudstorage.ErrOfficial115Grant) || (j.provider == oneDrivePairSchedule && errors.Is(e, onedrive.ErrProviderGrant)) {
			if revoker, ok := j.source.(interface{ Revoke() }); ok {
				revoker.Revoke()
			}
			// An expired grant can arrive after an outbound create. Stop the
			// exact grant, but tell the operator to reconcile the possible write.
			if errors.Is(e, cloudstorage.ErrBaiduUploadUncertain) {
				set("check-remote", false, nil, &result)
			} else {
				set("auth-failed", false, nil, &result)
			}
			return
		}
		if errors.Is(e, cloudstorage.ErrAlipanPairScope) {
			set("alipan-scope-stopped", false, nil, nil)
			return
		}
		if isAlipanPair(j.provider) && errors.Is(e, cloudstorage.ErrAlipanPairUploadUnknown) {
			set("alipan-upload-unknown", false, nil, &result)
			return
		}
		if errors.Is(e, cloudstorage.ErrQuarkScheduleRoster) {
			set("check-remote-roster", false, nil, nil)
			return
		}
		if errors.Is(e, onedrive.ErrPairRoster) {
			set("check-remote-roster", false, nil, &result)
			return
		}
		if errors.Is(e, onedrive.ErrPairPrior) {
			set("check-prior", false, nil, &result)
			return
		}
		if errors.Is(e, cloudstorage.ErrBaiduRosterChanged) ||
			(officialInboundSchedule(j.provider) && (errors.Is(e, cloudstorage.ErrIncomplete) || errors.Is(e, cloudstorage.ErrProvider))) {
			set("check-remote-roster", false, nil, &result)
			return
		}
		if errors.Is(e, cloudstorage.ErrQuarkPriorDiscrepancy) {
			set("check-prior", false, nil, &result)
			return
		}
		if j.provider == baiduUploadSchedule && errors.Is(e, cloudstorage.ErrBaiduScheduledHistoryClose) {
			set("upload-record-unverified", false, nil, &result)
			return
		}
		if errors.Is(e, cloudstorage.ErrBaiduScheduledPrior) {
			set("check-prior", false, nil, &result)
			return
		}
		// A first lost create reply carries the same exact proof as a later
		// unresolved reservation. Do not require another Start to check it.
		if errors.Is(e, cloudstorage.ErrQuarkOutboundUncertain) || errors.Is(e, cloudstorage.ErrBaiduScheduledWrite) ||
			(j.provider == baiduPairSchedule && errors.Is(e, cloudstorage.ErrBaiduUploadUncertain)) {
			set("check-remote", false, nil, &result)
			return
		}
		// A local mutation can race a stop or owner retirement. Do not
		// turn an uncertain write into an ordinary cancellation receipt.
		if (j.provider == "baidu" || officialInboundSchedule(j.provider)) &&
			(errors.Is(e, errStorageScheduleWrite) || errors.Is(e, errBaiduPairMedia)) {
			set("check-local", false, nil, &result)
			return
		}
		if ctx.Err() != nil || !j.source.Active() || !s.storageScheduleAuthority(j.owner) {
			// Keep verified changes from a partially committed round, but
			// don't replace prior counts or invent a completed round when
			// cancellation won before the first committed transfer.
			var partial *storageScheduleStatus
			if result.Copied > 0 || result.Uploaded > 0 || result.Imported > 0 || len(result.Rows) > 0 || len(result.PairRows) > 0 {
				partial = &result
			}
			set("stopped", false, nil, partial)
			return
		}
		if (j.provider == baiduPairSchedule || j.provider == baiduUploadSchedule) && errors.Is(e, errBaiduPairMedia) {
			set("pair-media-unavailable", false, nil, &result)
			return
		}
		if j.provider == baiduUploadSchedule && errors.Is(e, cloudstorage.ErrBaiduPairAccountChanged) {
			set("upload-account-changed", false, nil, &result)
			return
		}
		if j.provider == baiduPairSchedule && errors.Is(e, cloudstorage.ErrBaiduPairAccountChanged) {
			set("pair-account-changed", false, nil, &result)
			return
		}
		if (j.provider == baiduPairSchedule || j.provider == baiduUploadSchedule) &&
			errors.Is(e, cloudstorage.ErrBaiduPairLocalRecordUnverified) {
			result.CheckUploadName = ""
			result.baiduPairProof = cloudstorage.BaiduFileDigest{}
			set("pair-local-record-unverified", false, nil, &result)
			return
		}
		if j.provider == baiduPairSchedule && errors.Is(e, cloudstorage.ErrBaiduPairRoundLimit) {
			set("pair-round-limit", false, nil, &result)
			return
		}
		if e != nil && storagePaired(j.provider) {
			// Combined partial results are shown as such; nothing is replayed
			// or repeated after a failed/uncertain step without a new start.
			set("pair-stopped", false, nil, &result)
			return
		}
		state, delay := "complete", interval
		if e != nil {
			var limited *onedrive.Throttled
			var storage *fb.Error
			switch {
			case errors.As(e, &limited):
				state, delay = "throttled", max(interval, limited.Delay)
			case errors.Is(e, onedrive.ErrProviderGrant), errors.Is(e, onedrive.ErrDisconnected), errors.Is(e, cloudstorage.ErrScope):
				set("stopped", false, nil, &result)
				return
			case errors.As(e, &storage) && storage.Code != "files_busy":
				set("check-local", false, nil, &result)
				return
			case errors.Is(e, errStorageScheduleWrite), j.provider == baiduUploadSchedule && errors.Is(e, cloudstorage.ErrInvalid):
				set("check-local", false, nil, &result)
				return
			default:
				state = "incomplete"
			}
		}
		next := time.Now().Add(delay)
		if end, ok := ctx.Deadline(); ok && !next.Before(end) {
			set(state, false, nil, &result)
			return
		}
		set(state, true, &next, &result)
		timer := time.NewTimer(delay)
		// Poll local authority only, never Graph, while waiting. A signed-in
		// owner can disconnect or revoke this exact management session.
		check := time.NewTicker(time.Second)
	wait:
		for {
			select {
			case <-ctx.Done():
				break wait
			case <-timer.C:
				break wait
			case <-check.C:
				if !s.storageScheduleAuthority(j.owner) {
					j.cancel()
					break wait
				}
			}
		}
		check.Stop()
		timer.Stop()
	}
}

// Keep a stopped pair's exact per-direction receipts alongside the counters.
// An uncertain remote result is not a completed write and must never look
// the same to the operator as an unattempted step.
func regionalScheduledPairStatus(provider string, result cloudstorage.BaiduPairView) storageScheduleStatus {
	out := storageScheduleStatus{Uploaded: result.Uploaded, Imported: result.Imported, Kept: result.Kept}
	switch provider {
	case baiduPairSchedule, reference115PairSchedule, reference115UploadSchedule, alipanPairSchedule, alipanUploadSchedule:
		if !result.Stopped {
			return out
		}
	case quarkPairSchedule:
		// Preserve its existing success and partial receipts.
	default:
		return out
	}
	if provider == baiduPairSchedule {
		out.baiduPairProof = result.CheckUpload
	}
	for _, step := range result.Steps {
		out.PairRows = append(out.PairRows, storageSchedulePairRow{step.Name, step.Direction, step.State})
	}
	return out
}

var errStorageScheduleWrite = errors.New("onedrive local import result needs checking")

func (s *Server) runStorageScheduleRound(ctx context.Context, j *storageScheduleJob) (out storageScheduleStatus, err error) {
	if j.provider == oneDrivePairSchedule {
		bound, ok := j.source.(*onedrive.ScheduledPair)
		if !ok {
			return out, cloudstorage.ErrScope
		}
		active := func() bool { return ctx.Err() == nil && s.storageScheduleAuthority(j.owner) }
		work, e := s.buildBaiduPairWork(ctx, j.owner, cloudBatchTarget{Parent: j.target.Parent}, &baiduPairFolderBinding{name: j.localName, parent: j.localParent}, active)
		if e != nil {
			return out, e
		}
		round, e := bound.Run(ctx, work)
		out.Uploaded, out.Imported, out.Kept = round.Uploaded, round.Imported, round.Kept
		for _, r := range round.Rows {
			out.PairRows = append(out.PairRows, storageSchedulePairRow{r.Name, r.Direction, r.State})
		}
		return out, e
	}
	if storagePaired(j.provider) {
		type pairSource interface {
			RunPair(context.Context, cloudstorage.BaiduPairWork) (cloudstorage.BaiduPairView, error)
		}
		bound, ok := j.source.(pairSource)
		if !ok {
			return out, cloudstorage.ErrScope
		}
		active := func() bool { return ctx.Err() == nil && s.storageScheduleAuthority(j.owner) }
		binding := &baiduPairFolderBinding{name: j.localName, parent: j.localParent, waitForLocalAdmission: isAlipanPair(j.provider)}
		if j.provider == baiduPairSchedule {
			if !j.baiduPairMedia.observed {
				return out, errBaiduPairMedia
			}
			binding.media = &j.baiduPairMedia
		}
		work, e := s.buildBaiduPairWork(ctx, j.owner, cloudBatchTarget{Parent: j.target.Parent}, binding, active)
		if e != nil {
			return out, e
		}
		if isAlipanPair(j.provider) {
			source, ok := j.source.(*cloudstorage.AlipanPairSource)
			if !ok {
				return out, cloudstorage.ErrScope
			}
			var result cloudstorage.BaiduPairView
			var proof cloudstorage.AlipanPairProof
			if j.provider == alipanUploadSchedule {
				result, proof, err = source.RunUploadWithProof(ctx, work, j.alipanJobRevision)
			} else {
				result, proof, err = source.RunPairWithProof(ctx, work, j.alipanJobRevision)
			}
			out = regionalScheduledPairStatus(j.provider, result)
			out.alipanProof = proof
			return out, err
		}
		if j.provider == baiduPairSchedule && j.baiduPairPresetID != "" {
			source, ok := j.source.(*cloudstorage.BaiduScheduledSource)
			if !ok {
				return out, cloudstorage.ErrScope
			}
			s.storageScheduleMu.Lock()
			round := j.status.Rounds + 1
			s.storageScheduleMu.Unlock()
			origin := func(call context.Context, remote, account string, file cloudstorage.BaiduFileDigest) ([32]byte, error) {
				if !active() {
					return [32]byte{}, cloudstorage.ErrScope
				}
				return s.gateway.BaiduPairFileOrigin(call, j.owner, j.baiduPairPresetID, remote, account, file.Name, file.SHA256, file.Size)
			}
			result, e := source.RunSavedBaiduPair(ctx, work, j.baiduPairReceiptRevision, round, origin)
			return regionalScheduledPairStatus(j.provider, result), e
		}
		var result cloudstorage.BaiduPairView
		if j.provider == reference115UploadSchedule {
			uploader, ok := j.source.(interface {
				RunUpload(context.Context, cloudstorage.BaiduPairWork) (cloudstorage.BaiduPairView, error)
			})
			if !ok {
				return out, cloudstorage.ErrScope
			}
			result, e = uploader.RunUpload(ctx, work)
		} else {
			result, e = bound.RunPair(ctx, work)
		}
		return regionalScheduledPairStatus(j.provider, result), e
	}

	if j.provider == quarkUploadSchedule {
		return s.runQuarkOwnedOutbound(ctx, j)
	}
	if j.provider == baiduUploadSchedule {
		return s.runBaiduScheduledUploadRound(ctx, j)
	}
	readSource, ok := j.source.(scheduledStorageSource)
	if !ok {
		return out, cloudstorage.ErrScope
	}
	current := func() bool { return ctx.Err() == nil && j.source.Active() && s.storageScheduleAuthority(j.owner) }
	if !current() {
		return out, cloudstorage.ErrScope
	}
	checkTarget := func(v *fb.FolderMedia, a fb.Access) (fb.FolderListing, error) {
		if j.provider == "baidu" {
			media := j.baiduPairMedia
			if !media.observed || media.observeBaidu(s.gateway.BaiduScheduleScope(a)) != nil {
				return fb.FolderListing{}, errBaiduPairMedia
			}
		} else if officialInboundSchedule(j.provider) {
			if err := j.baiduPairMedia.verifyInbound(s.gateway.PairedFolderMediaScope(a)); err != nil {
				return fb.FolderListing{}, err
			}
		}
		if officialInboundSchedule(j.provider) && !same115Observation(a, j.official115Observation) {
			return fb.FolderListing{}, errBaiduPairMedia
		}
		return loadCloudBatchTarget(v, a, j.target)
	}
	existing := map[string]bool{}
	record := func(f fb.FolderListing) {
		for _, row := range f.Items {
			existing[fb.NameKey(row.Name)] = true
		}
		for _, row := range f.Trash {
			existing[fb.NameKey(row.Name)] = true
		}
		for _, row := range f.Children {
			existing[fb.NameKey(row.Name)] = true
		}
	}
	e := s.gateway.WithEnrolledFolderMedia(ctx, j.owner, func(v *fb.FolderMedia, a fb.Access) error {
		f, e := checkTarget(v, a)
		if e == nil {
			record(f)
		}
		return e
	})
	if e != nil {
		return out, e
	}
	if !current() {
		return out, cloudstorage.ErrScope
	}
	guarded := readSource.Guard(ctx, func() bool { return s.storageScheduleAuthority(j.owner) })
	rows, e := readSource.List(guarded)
	if e != nil {
		return out, e
	}
	present := map[string]int{}
	for _, row := range rows {
		present[fb.NameKey(row.Name)]++
	}
	files := make([]cloudstorage.Download, 0, 8)
	defer func() {
		for _, f := range files {
			clear(f.Data)
		}
	}()
	var size int64
	for _, row := range rows {
		key := fb.NameKey(row.Name)
		if row.Kind == cloudstorage.KindFolder {
			continue
		}
		if existing[key] {
			out.Kept++
			continue
		}
		if (j.provider == cloudstorage.OfficialAlipanProvider && row.Version == "") || present[key] != 1 || fb.ValidateName(row.Name) != nil || row.Kind != cloudstorage.KindBinary || row.Bytes < 0 || row.Bytes > 16<<20 || len(files) >= 8 || size+row.Bytes > 32<<20 {
			out.Skipped++
			continue
		}
		if !current() {
			return out, cloudstorage.ErrScope
		}
		f, e := readSource.Read(guarded, row)
		if e != nil {
			return out, e
		}
		files = append(files, f)
		size += row.Bytes
	}
	if len(files) == 0 {
		return out, nil
	}
	if j.provider == "baidu" || officialInboundSchedule(j.provider) {
		// Scoped offset pages are not a snapshot. Individual file checks
		// cannot prove the candidate still belongs to the reviewed roster.
		confirmed, e := readSource.List(guarded)
		if e != nil {
			return out, e
		}
		if !slices.Equal(rows, confirmed) {
			if j.provider == "baidu" {
				return out, cloudstorage.ErrBaiduRosterChanged
			}
			return out, cloudstorage.ErrIncomplete
		}
	}
	if j.provider == cloudstorage.QuarkOwnedProvider {
		// This isolated adapter already checked each individual download.
		// Compare the full digest-qualified direct roster once more before
		// publishing any file; an earlier file may move during a later read.
		confirmed, e := readSource.List(guarded)
		if e != nil {
			return out, e
		}
		if !sameOwnedQuarkInboundRoster(rows, confirmed) {
			return out, cloudstorage.ErrQuarkScheduleRoster
		}
	}
	if !current() {
		return out, cloudstorage.ErrScope
	}
	e = s.gateway.WithEnrolledFolderMedia(ctx, j.owner, func(v *fb.FolderMedia, a fb.Access) error {
		before, e := checkTarget(v, a)
		if e != nil {
			return e
		}
		var officialInboundScope core.MountedFolderMediaReviewScope
		if officialInboundSchedule(j.provider) {
			officialInboundScope, e = s.gateway.PairedFolderMediaScope(a)
			if e != nil {
				return e
			}
		}
		for _, f := range files {
			// The media authenticates every mutation, not just its initial open.
			if !current() {
				return cloudstorage.ErrScope
			}
			req := fb.FolderUploadRequest{Parent: j.target.Parent, ParentRevision: j.target.Revision, Name: f.Entry.Name, Version: j.target.Version, Generation: j.target.Generation}
			var item, attempted fb.Item
			var e error
			var checksum string
			if source, ok := readSource.(*cloudstorage.OfficialAlipanScheduledRead); ok {
				item, attempted, e = v.UploadGuardedObserved(a, req, f.Data, f.SHA256, func(commit func() error) error {
					return source.Publish(guarded, commit)
				})
				// Ali's listing version is opaque. Read already verified the provider
				// checksum; the exact terminal item retains its verified SHA-256.
			} else if j.provider == cloudstorage.Official115Provider {
				item, attempted, e = v.UploadObserved(a, req, f.Data, f.SHA256)
				if valid115ImportSelection(req.Parent, f.Entry) {
					checksum = f.Entry.Version[:40]
				}
			} else {
				item, e = v.Upload(a, req, f.Data)
			}
			if fb.ErrorCode(e) == "files_storage_uncertain" && official115StoredID.MatchString(attempted.ID) &&
				attempted.Name == f.Entry.Name && attempted.Bytes == f.Entry.Bytes && attempted.SHA256 == f.SHA256 &&
				(checksum != "" || j.provider == cloudstorage.OfficialAlipanProvider) {
				out.officialInboundImportAttempt = &officialInboundImportAttempt{
					item: attempted, checksum: checksum, registration: j.official115Observation,
					before: before.Current, version: before.Version, generation: before.Generation, scope: officialInboundScope,
				}
			}
			if e != nil || item.SHA256 != f.SHA256 {
				return errStorageScheduleWrite
			}
			out.Copied++
			after, e := v.List(a, j.target.Parent)
			if e != nil {
				return errStorageScheduleWrite
			}
			before = after
			j.target.Revision, j.target.Version, j.target.Generation = after.Current.Revision, after.Version, after.Generation
		}
		return nil
	})
	if e != nil && out.Copied > 0 && !errors.Is(e, cloudstorage.ErrScope) {
		return out, errStorageScheduleWrite
	}
	return out, e
}

// This compares only the adapter's independently verified candidates, not
// account contents or a provider snapshot. Upstream order is not identity.
func sameOwnedQuarkInboundRoster(initial, observed []cloudstorage.Entry) bool {
	if len(initial) != len(observed) {
		return false
	}
	still := make(map[cloudstorage.Entry]struct{}, len(initial))
	for _, item := range initial {
		still[item] = struct{}{}
	}
	for _, item := range observed {
		if _, ok := still[item]; !ok {
			return false
		}
		delete(still, item)
	}
	return len(still) == 0
}
