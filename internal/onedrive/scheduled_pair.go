package onedrive

import (
	"context"
	"errors"
	"maps"
	"slices"
	"strings"
	"time"

	"happy.local/happy/internal/cloudstorage"
)

var ErrPairRoster = errors.New("scoped OneDrive directory listings do not agree")

type pairMutationGuardKey struct{}

func pairMutationAllowed(ctx context.Context) bool {
	if ctx == nil || !scheduledRequestAllowed(ctx) {
		return false
	}
	guard, _ := ctx.Value(pairMutationGuardKey{}).(func() bool)
	return guard == nil || guard()
}

var ErrPairPrior = errors.New("previous OneDrive write cannot be verified from this roster")

type PairRow struct {
	Name      string `json:"name"`
	Direction string `json:"direction"`
	State     string `json:"state"`
}
type PairRound struct {
	Uploaded, Imported, Kept int
	Rows                     []PairRow
}
type ScheduledPair struct {
	w *UploadWorkflow
	a *uploadConnection
}

func (w *UploadWorkflow) BindScheduledPair(owner, session, folder string) (*ScheduledPair, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.prune()
	a := w.active
	if !w.pairJournalCurrent() {
		return nil, ErrUploadJournal
	}
	if a == nil || a.owner != owner || session == "" || a.session != session || a.folder != folder || !a.base.scheduleAllowed || a.ctx.Err() != nil || !w.base.stillConnected(a.base) {
		return nil, ErrDisconnected
	}
	return &ScheduledPair{w, a}, nil
}
func (s *ScheduledPair) Context() context.Context { return s.a.ctx }
func (s *ScheduledPair) Name() string             { return s.a.folderName }
func (s *ScheduledPair) Deadline() time.Time      { d, _ := s.a.ctx.Deadline(); return d }
func (s *ScheduledPair) Revoke() {
	w := s.w
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.active == s.a {
		s.a.cancel()
		w.active = nil
		w.clearReview()
	}
}
func (s *ScheduledPair) Active() bool {
	s.w.mu.Lock()
	active := s.w.active == s.a && s.a.ctx.Err() == nil && s.w.base.stillConnected(s.a.base)
	s.w.mu.Unlock()
	return active && s.w.pairJournalCurrent()
}

type pairSnapshot struct {
	rows    []Entry
	blocked map[string]bool
}

// This detects a discrepancy, not a guaranteed snapshot. Even matching lists
// cannot prove absence; creates still must use the provider no-replace option.
func (c *Client) stablePairSnapshot(ctx context.Context, folder string) (pairSnapshot, error) {
	scan := func() (pairSnapshot, error) {
		b := map[string]bool{}
		l, e := c.listDirect(ctx, folder, b)
		if e != nil {
			return pairSnapshot{}, e
		}
		slices.SortFunc(l, func(a, b Entry) int { return strings.Compare(a.ID, b.ID) })
		return pairSnapshot{l, b}, nil
	}
	first, e := scan()
	if e != nil {
		return pairSnapshot{}, e
	}
	again, e := scan()
	if e != nil {
		return pairSnapshot{}, e
	}
	if !slices.Equal(first.rows, again.rows) || !maps.Equal(first.blocked, again.blocked) {
		return pairSnapshot{}, ErrPairRoster
	}
	return again, nil
}

type pairTransfer struct {
	row    PairRow
	local  cloudstorage.BaiduPairLocal
	remote Entry
}

func planScheduledPair(local []cloudstorage.BaiduPairLocal, remote pairSnapshot, validImport func(string) bool) ([]pairTransfer, error) {
	if len(local) > 256 || validImport == nil {
		return nil, ErrFillSource
	}
	l := map[string]cloudstorage.BaiduPairLocal{}
	r := map[string]Entry{}
	for _, entry := range remote.rows {
		name := fillName(entry.Name)
		if _, exists := r[name]; exists {
			return nil, ErrPairRoster
		}
		r[name] = entry
	}
	for _, entry := range local {
		name := fillName(entry.Name)
		if _, exists := l[name]; exists {
			return nil, ErrFillSource
		}
		l[name] = entry
	}
	out := []pairTransfer{}
	transfers, bytes := 0, int64(0)
	for _, entry := range local {
		k := fillName(entry.Name)
		if remote.blocked[k] || r[k].ID != "" {
			out = append(out, pairTransfer{row: PairRow{entry.Name, "", "kept"}, local: entry, remote: r[k]})
			continue
		}
		if !entry.Protected && validNewName(entry.Name) && entry.Bytes > 0 && entry.Bytes <= maxDownloadBytes {
			transfers++
			bytes += int64(entry.Bytes)
			out = append(out, pairTransfer{row: PairRow{entry.Name, "upload", "not-started"}, local: entry})
		}
	}
	for _, entry := range remote.rows {
		k := fillName(entry.Name)
		if _, exists := l[k]; exists || remote.blocked[k] || !ValidImportEntry(entry) || !validImport(entry.Name) {
			continue
		}
		transfers++
		bytes += entry.Size
		out = append(out, pairTransfer{row: PairRow{entry.Name, "import", "not-started"}, remote: entry})
	}
	if transfers > maxFillFiles || bytes > maxFillTotal || len(out) > 256 {
		return nil, ErrFillSource
	}
	slices.SortFunc(out, func(a, b pairTransfer) int {
		// Publish verified outbound receipts before the inbound phase.
		order := func(d string) int {
			if d == "upload" {
				return 0
			}
			if d == "import" {
				return 1
			}
			return 2
		}
		if d := order(a.row.Direction) - order(b.row.Direction); d != 0 {
			return d
		}
		return strings.Compare(a.row.Name, b.row.Name)
	})
	return out, nil
}

func (s *ScheduledPair) Run(ctx context.Context, work cloudstorage.BaiduPairWork) (out PairRound, err error) {
	if ctx == nil || ctx.Err() != nil || work.Active == nil || work.Check == nil || work.Read == nil || work.Save == nil || work.ValidateImport == nil || !work.Active() {
		return out, ErrDisconnected
	}
	w, a := s.w, s.a
	w.mu.Lock()
	if w.active != a || a.ctx.Err() != nil || a.working || w.review != nil || w.fill != nil || !w.base.stillConnected(a.base) {
		w.mu.Unlock()
		return out, ErrDisconnected
	}
	a.working = true
	w.mu.Unlock()
	defer func() { w.mu.Lock(); a.working = false; w.mu.Unlock() }()
	call, stop := linkedFillContext(ctx, a.ctx)
	defer stop()
	call = context.WithValue(call, scheduleGuardKey{}, func() bool { return s.Active() && work.Active() })
	current := func() bool {
		return scheduledRequestAllowed(call) && work.Check(call) == nil && scheduledRequestAllowed(call)
	}
	if !current() {
		return out, ErrDisconnected
	}
	snapshot, e := a.uploader.scope.stablePairSnapshot(call, a.folder)
	if e != nil {
		return out, e
	}
	plan, e := planScheduledPair(work.Roster, snapshot, work.ValidateImport)
	if e != nil {
		return out, e
	}
	if !current() {
		return out, ErrDisconnected
	}
	j, e := w.openCheckedJournal(a.account)
	if e != nil {
		return out, e
	}
	defer j.Close()
	for _, p := range plan {
		out.Rows = append(out.Rows, p.row)
	}
	// Compare past write evidence before any body transmission in this round.
	for i, p := range plan {
		if p.local.Protected || !validNewName(p.local.Name) || p.local.Bytes < 1 {
			continue
		}
		prior, exists, e := j.pairPrior(a.uploader.scope.drive, a.folder, p.local.Name, p.local.SHA256, p.local.Bytes)
		if exists && (e != nil || prior.ID != p.remote.ID || prior.Name != p.remote.Name || prior.Size != p.remote.Size || p.remote.Folder) {
			out.Rows[i] = PairRow{p.row.Name, "upload", "check-prior"}
			return out, ErrPairPrior
		}
	}
	for i, p := range plan {
		if p.row.Direction == "" {
			out.Kept++
			continue
		}
		if !current() {
			return out, ErrDisconnected
		}
		if p.row.Direction == "upload" {
			body, e := work.Read(call, p.local)
			if e != nil || !current() {
				clear(body)
				return out, ErrFillSource
			}
			writeCall := context.WithValue(call, pairMutationGuardKey{}, current)
			r, e := a.uploader.CreateDurable(writeCall, j, a.folder, p.row.Name, body)
			clear(body)
			switch {
			case e == nil && !r.Historical:
				out.Uploaded++
				out.Rows[i].State = "verified"
			case errors.Is(e, ErrProviderGrant):
				out.Rows[i].State = "unknown"
				return out, e
			case errors.Is(e, ErrUploadConflict):
				out.Kept++
				out.Rows[i].State = "kept"
			default:
				out.Rows[i].State = "unknown"
				return out, ErrPairPrior
			}
			continue
		}
		want := cloudstorage.Entry{ID: p.remote.ID, Name: p.remote.Name, Kind: cloudstorage.KindBinary, Version: p.remote.Revision, Bytes: p.remote.Size}
		reader := folderExportReader{a.uploader.scope, a.folder, map[string]cloudstorage.Entry{want.ID: want}}
		payload, e := reader.Download(call, want.ID)
		if e != nil || !current() {
			clear(payload.Data)
			out.Rows[i].State = "import-stopped"
			if e != nil {
				return out, e
			}
			return out, ErrDisconnected
		}
		state, e := work.Save(call, payload)
		clear(payload.Data)
		out.Rows[i].State = state
		if e != nil || state != "verified" {
			return out, ErrFillSource
		}
		out.Imported++
	}
	return out, nil
}
