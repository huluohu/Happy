package cloudstorage

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"slices"
	"time"
)

// ErrBaiduPairLocalRecordUnverified stops scheduled Baidu pairs before
// further transfer when the original local reservation cannot be reconciled.
var ErrBaiduPairLocalRecordUnverified = errors.New("baidu pair local upload record unverified")

type BaiduPairLocal struct {
	Name      string
	SHA256    string
	Bytes     int
	Protected bool
}

type BaiduPairView struct {
	Local       string          `json:"local"`
	Remote      string          `json:"remote"`
	Review      string          `json:"review,omitempty"`
	Steps       []baiduPairStep `json:"steps"`
	Uploaded    int             `json:"uploaded"`
	Imported    int             `json:"imported"`
	Kept        int             `json:"kept"`
	Stopped     bool            `json:"stopped"`
	CheckUpload BaiduFileDigest `json:"-"`
}

type baiduPairReview struct {
	id      string
	proof   [32]byte
	expires time.Time
}

type BaiduPairWork struct {
	// ExpectedGrant is the manual caller's directory review ID. An omitted
	// pin keeps the old wire contract; the single-use review still applies.
	ExpectedGrant  string
	Local, Binding string
	Roster         []BaiduPairLocal
	Active         func() bool
	Check          func(context.Context) error
	Read           func(context.Context, BaiduPairLocal) ([]byte, error)
	Save           func(context.Context, Download) (string, error)
	ValidateImport func(string) bool
}

// BaiduPair performs a single reviewed, non-destructive fill. The lease owns
// the short-lived nonce; an explicit confirmation consumes it before I/O.
func (c *BrowserConnection) BaiduPair(ctx context.Context, session, remote, nonce string, in BaiduPairWork) (out BaiduPairView, err error) {
	bound, e := c.BindBaiduScheduledUpload(session, remote)
	if e != nil {
		return out, e
	}
	return bound.pair(ctx, nonce, in, false)
}

// RunPair is used only by a running, separately approved same-pair schedule.
// It never makes, clears or consumes a manual review.
func (s *BaiduScheduledSource) RunPair(ctx context.Context, in BaiduPairWork) (BaiduPairView, error) {
	return s.pair(ctx, "", in, true)
}

func (s *BaiduScheduledSource) pair(ctx context.Context, nonce string, in BaiduPairWork, scheduled bool) (BaiduPairView, error) {
	return s.pairWithHistory(ctx, nonce, in, scheduled, nil)
}

func (s *BaiduScheduledSource) pairWithHistory(ctx context.Context, nonce string, in BaiduPairWork, scheduled bool, history *baiduPairHistoryRun) (out BaiduPairView, err error) {
	c, remote := s.c, s.folder
	if !c.baiduBatchWritable() || in.Active == nil || in.Check == nil || in.Read == nil || in.Save == nil || in.ValidateImport == nil || !c.archiveBusy.CompareAndSwap(false, true) {
		return out, ErrScope
	}
	defer c.archiveBusy.Store(false)
	defer func() {
		if errors.Is(err, ErrBaiduGrant) {
			s.Revoke()
		}
	}()
	call, cancel := browserOperation(ctx, s.Context())
	defer cancel()
	call = s.Guard(call, in.Active)
	check := func(ctx context.Context) error {
		if !c.baiduUploadReady() || !baiduScheduledAllowed(ctx) {
			return ErrScope
		}
		return in.Check(ctx)
	}
	var old *baiduPairReview
	if !scheduled {
		c.mu.Lock()
		// Check the actual lease under the same lock that consumes its nonce.
		// A stale preview must not erase a fresh review on the replacement.
		if c.lease != s.lease || (in.ExpectedGrant != "" && (len(in.ExpectedGrant) != 43 ||
			subtle.ConstantTimeCompare([]byte(in.ExpectedGrant), []byte(s.lease.baiduDirectoryGrant)) != 1)) {
			c.mu.Unlock()
			return out, ErrScope
		}
		old = s.lease.baiduPairReview
		if nonce != "" && (old == nil || !c.clock().Before(old.expires) || subtle.ConstantTimeCompare([]byte(nonce), []byte(old.id)) != 1) {
			c.mu.Unlock()
			return out, ErrScope
		}
		s.lease.baiduPairReview = nil
		c.mu.Unlock()
	}
	if err = check(call); err != nil {
		return out, err
	}
	if scheduled {
		if err := s.verifyWriteAccount(call); err != nil {
			return out, err
		}
	}
	reader, err := s.reader(call)
	if err != nil {
		return out, err
	}
	cat, ok := reader.(*BaiduApprovedCatalog)
	if !ok || cat.folder != remote {
		return out, ErrScope
	}
	roster, err := stableBaiduRoster(call, cat)
	if err != nil {
		return out, err
	}
	items := make([]baiduPairLocal, 0, len(in.Roster))
	for _, f := range in.Roster {
		items = append(items, baiduPairLocal{f.Name, f.SHA256, f.Bytes, f.Protected})
	}
	p, err := planBaiduPair(items, roster)
	if err != nil {
		return out, err
	}
	for _, f := range p.imports {
		if !in.ValidateImport(f.Name) {
			return out, ErrInvalid
		}
	}
	// A saved pair is bound to the same account for the entire round, not
	// merely before listing. Reject a changed account before either transfer.
	if scheduled {
		if !baiduScheduledAllowed(call) {
			return out, ErrScope
		}
		if err := s.verifyWriteAccount(call); err != nil {
			return out, err
		}
	}
	if err = check(call); err != nil {
		return out, err
	}
	out = BaiduPairView{Local: in.Local, Remote: remote, Kept: p.kept, Steps: []baiduPairStep{}}
	if !scheduled {
		wire, err := json.Marshal(struct {
			Local, Binding, Remote string
			Items                  []BaiduPairLocal
			Entries                []Entry
		}{in.Local, in.Binding, remote, in.Roster, roster.Entries})
		if err != nil {
			return out, ErrInvalid
		}
		digest := sha256.Sum256(wire)
		if nonce == "" {
			var id [32]byte
			if _, err = rand.Read(id[:]); err != nil {
				return BaiduPairView{}, ErrProvider
			}
			out.Review = base64.RawURLEncoding.EncodeToString(id[:])
			c.mu.Lock()
			if c.lease != s.lease || call.Err() != nil || !c.clock().Before(s.lease.expires) {
				c.mu.Unlock()
				return BaiduPairView{}, ErrScope
			}
			s.lease.baiduPairReview = &baiduPairReview{out.Review, digest, c.clock().Add(3 * time.Minute)}
			c.mu.Unlock()
			for _, f := range p.upload {
				out.Steps = append(out.Steps, baiduPairStep{f.name, "upload", "planned"})
			}
			for _, f := range p.imports {
				out.Steps = append(out.Steps, baiduPairStep{f.Name, "import", "planned"})
			}
			return out, nil
		}
		if old.proof != digest || !c.clock().Before(old.expires) {
			return BaiduPairView{}, ErrScope
		}
	}
	if scheduled {
		// Check prior reservations before any transfer, including planned
		// uploads absent from the remote roster. Absence does not settle a
		// possibly committed upload or release unrelated work in this round.
		hits := make(map[string][]Entry)
		for _, row := range roster.Entries {
			key := baiduCompareKey(row.Name)
			hits[key] = append(hits[key], row)
		}
		localNames := make(map[string]int)
		for _, f := range items {
			localNames[baiduCompareKey(f.name)]++
		}
		planned := make(map[string]bool, len(p.upload))
		for _, f := range p.upload {
			planned[baiduCompareKey(f.name)] = true
		}
		fence := c.baiduUpload.fence
		app := c.baiduUpload.app
		var verifiedPrior []baiduPairLocal
		unsettled := func(f baiduPairLocal, verifiable bool) (BaiduPairView, error) {
			out.Stopped = true
			if verifiable {
				out.CheckUpload = BaiduFileDigest{Name: f.name, SHA256: f.sum, Size: f.size}
				out.Steps = append(out.Steps, baiduPairStep{f.name, "upload", "unknown"})
			} else {
				out.Steps = append(out.Steps, baiduPairStep{f.name, "upload", "not-started"})
			}
			for _, pending := range p.upload {
				if baiduCompareKey(pending.name) != baiduCompareKey(f.name) {
					out.Steps = append(out.Steps, baiduPairStep{pending.name, "upload", "not-started"})
				}
			}
			for _, pending := range p.imports {
				out.Steps = append(out.Steps, baiduPairStep{pending.Name, "import", "not-started"})
			}
			if verifiable {
				return out, ErrBaiduScheduledWrite
			}
			return out, ErrBaiduPairLocalRecordUnverified
		}
		for _, f := range items {
			key := baiduCompareKey(f.name)
			matching := hits[key]
			if (len(matching) == 0 && !planned[key]) || !validBaiduUploadName(f.name) {
				continue
			}
			prior := fence.lookupPriorBaidu(app, remote, f.name, f.sum, f.size)
			if prior == baiduPriorAbsent {
				continue
			}
			if err := check(call); err != nil {
				return out, err
			}
			proof := BaiduFileDigest{Name: f.name, SHA256: f.sum, Size: f.size}
			if prior != baiduPriorExact || f.protected || localNames[key] != 1 || !validBaiduUpload(f.name, f.sum, f.size) {
				return unsettled(f, false)
			}
			data, readErr := in.Read(call, BaiduPairLocal{Name: f.name, SHA256: f.sum, Bytes: f.size})
			sum := sha256.Sum256(data)
			exactLocal := readErr == nil && len(data) == f.size && hex.EncodeToString(sum[:]) == f.sum
			clear(data)
			if readErr != nil {
				return out, readErr
			}
			if !exactLocal {
				return out, ErrIncomplete
			}
			if err := s.verifyWriteAccount(call); err != nil {
				return out, err
			}
			if err := check(call); err != nil {
				return out, err
			}
			verdict, err := baiduVerifyOne(call, cat, matching, proof)
			if err != nil {
				return out, err
			}
			if err := check(call); err != nil {
				return out, err
			}
			// Equal reads are pinned again below before any transfer. A
			// conflicting or unreadable result returns early, so recheck the
			// same account here before exposing a recovery proof.
			if verdict != "equal" {
				if err := s.checkTransfer(call, check); err != nil {
					return out, err
				}
			}
			if fence.lookupPriorBaidu(app, remote, f.name, f.sum, f.size) != baiduPriorExact {
				return unsettled(f, false)
			}
			if verdict != "equal" {
				return unsettled(f, true)
			}
			verifiedPrior = append(verifiedPrior, f)
		}
		if len(verifiedPrior) != 0 {
			if err := s.verifyWriteAccount(call); err != nil {
				return out, err
			}
			if err := check(call); err != nil {
				return out, err
			}
			latest, err := stableBaiduRoster(call, cat)
			if err != nil {
				return out, err
			}
			if !slices.Equal(roster.Entries, latest.Entries) {
				return out, ErrBaiduRosterChanged
			}
			if err := s.verifyWriteAccount(call); err != nil {
				return out, err
			}
			if err := check(call); err != nil {
				return out, err
			}
			for _, f := range verifiedPrior {
				if fence.lookupPriorBaidu(app, remote, f.name, f.sum, f.size) != baiduPriorExact {
					return unsettled(f, false)
				}
			}
		}
	}
	transfer := func(ctx context.Context) error { return s.checkTransfer(ctx, check) }
	upload := func(ctx context.Context, f baiduPairLocal) (string, error) {
		data, e := in.Read(ctx, BaiduPairLocal{Name: f.name, SHA256: f.sum, Bytes: f.size})
		if e != nil {
			return "not-started", e
		}
		defer clear(data)
		sum := sha256.Sum256(data)
		if len(data) != f.size || hex.EncodeToString(sum[:]) != f.sum {
			return "not-started", ErrIncomplete
		}
		if e = check(ctx); e != nil {
			return "not-started", e
		}
		saveProof := func() {
			if scheduled {
				out.CheckUpload = BaiduFileDigest{Name: f.name, SHA256: f.sum, Size: f.size}
			}
		}
		file := BaiduFileDigest{Name: f.name, SHA256: f.sum, Size: f.size}
		var origin, slot [32]byte
		var key string
		if history != nil {
			origin, e = history.origin(ctx, remote, s.writeAccount, file)
			if e != nil || origin == [32]byte{} {
				return "not-started", ErrScope
			}
			if e = transfer(ctx); e != nil {
				return "not-started", e
			}
		}
		if e = c.baiduUpload.fence.reserveBaidu(c.baiduUpload.app, remote, f.name, f.sum, f.size); e != nil {
			// A name collision alone does not identify the bytes recorded in
			// the durable fence. Never attribute a prior attempt to a new file.
			if scheduled {
				if !errors.Is(e, ErrBaiduUploadReserved) ||
					!c.baiduUpload.fence.priorExactBaidu(c.baiduUpload.app, remote, f.name, f.sum, f.size) || check(ctx) != nil {
					return "not-started", e
				}
				saveProof()
			}
			return "unknown", ErrBaiduScheduledWrite
		}
		if history != nil {
			var ok bool
			key, slot, ok = history.journal.historySlot(c.baiduUpload.app, remote, file)
			if !ok || !history.journal.historyCreate(key+".pair-intent", baiduHistoryIntent(slot, origin, history.event)) {
				saveProof()
				return "unknown", ErrBaiduScheduledWrite
			}
		}
		r, e := cat.sendBaiduUpload(ctx, f.name, data, f.sum, true, transfer)
		if e != nil {
			saveProof()
			return "unknown", e
		}
		if r.Status == "stored" && r.Name == f.name && r.SHA256 == f.sum {
			if history != nil {
				current, err := history.origin(ctx, remote, s.writeAccount, file)
				latest, pinned, ok := history.journal.historySlot(c.baiduUpload.app, remote, file)
				intent := baiduHistoryIntent(slot, origin, history.event)
				if err != nil || current != origin || !ok || latest != key || pinned != slot ||
					subtle.ConstantTimeCompare(intent, history.journal.historyRead(key+".pair-intent")) != 1 ||
					check(ctx) != nil || !history.journal.historyCreate(key+".pair-stored", baiduHistoryStored(intent, r.ID)) ||
					!history.journal.historyCreate(key+".pair-ready", baiduHistoryReady(baiduHistoryStored(intent, r.ID))) ||
					baiduHistoryLookup(history.journal, key, slot, origin) != r.ID {
					saveProof()
					return "unknown", ErrBaiduScheduledWrite
				}
			}
			return "verified", nil
		}
		if r.Status == "conflict" {
			return "kept", nil
		}
		saveProof()
		return "unknown", ErrBaiduScheduledWrite
	}
	save := func(ctx context.Context, f Entry) (string, error) {
		data, e := downloadCatalogSelection(ctx, cat, f)
		if e != nil {
			return "not-started", e
		}
		defer clear(data.Data)
		sum := sha256.Sum256(data.Data)
		if data.Entry != f || int64(len(data.Data)) != f.Bytes || hex.EncodeToString(sum[:]) != data.SHA256 {
			return "not-started", ErrIncomplete
		}
		if e = transfer(ctx); e != nil {
			return "not-started", e
		}
		return in.Save(ctx, data)
	}
	result, err := runBaiduPair(call, p, check, upload, save)
	if result.Steps != nil {
		out.Steps = result.Steps
	}
	out.Uploaded, out.Imported, out.Kept, out.Stopped = result.Uploaded, result.Imported, result.Kept, err != nil
	return out, err
}
