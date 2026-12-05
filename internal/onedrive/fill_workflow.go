package onedrive

import (
	"context"
	"crypto/subtle"
	"errors"
	"time"
)

type FillReview struct {
	ID         string   `json:"reviewId"`
	SourceName string   `json:"sourceName,omitempty"`
	Plan       FillPlan `json:"plan"`
}
type FillOutcome struct {
	Name  string `json:"name"`
	State string `json:"state"`
}
type FillReceipt struct {
	Complete bool          `json:"complete"`
	Items    []FillOutcome `json:"items"`
}

type stagedFill struct {
	review         FillReview
	files          []FillSourceFile
	active         *uploadConnection
	expires        time.Time
	validateSource func(context.Context) error
}

func (s *stagedFill) clear() {
	for _, file := range s.files {
		clear(file.Data)
	}
	s.files = nil
}

// PrepareFill is a bounded, read-only review. Application adapters must
// supply only files admitted by their existing local file authorization.
// No local path or remote mutation is accepted by this method.
func (w *UploadWorkflow) PrepareFill(ctx context.Context, owner, session string, files []FillSourceFile) (FillReview, error) {
	return w.prepareFill(ctx, owner, session, files, "", nil)
}

// PrepareBoundFill requires an application-owned checked source lease and
// revalidates it before a permitted remote create. It accepts no raw path.
func (w *UploadWorkflow) PrepareBoundFill(ctx context.Context, owner, session string, files []FillSourceFile, sourceName string, validate func(context.Context) error) (FillReview, error) {
	if validate == nil || sourceName == "" {
		return FillReview{}, ErrFillSource
	}
	return w.prepareFill(ctx, owner, session, files, sourceName, validate)
}

func (w *UploadWorkflow) prepareFill(ctx context.Context, owner, session string, files []FillSourceFile, sourceName string, validate func(context.Context) error) (FillReview, error) {

	if ctx == nil || ctx.Err() != nil || len(files) < 1 || len(files) > maxFillFiles {
		return FillReview{}, ErrFillSource
	}
	total := 0
	for _, f := range files {
		if !validNewName(f.Name) || len(f.Data) < 1 || len(f.Data) > maxDownloadBytes {
			return FillReview{}, ErrFillSource
		}
		total += len(f.Data)
		if total > maxFillTotal {
			return FillReview{}, ErrFillSource
		}
	}
	w.mu.Lock()
	w.prune()
	a := w.active
	if a == nil || a.owner != owner || a.session != session {
		w.mu.Unlock()
		return FillReview{}, ErrDisconnected
	}
	if a.working || w.review != nil || w.fill != nil {
		w.mu.Unlock()
		return FillReview{}, ErrConnectionBusy
	}
	a.working = true
	w.mu.Unlock()
	staged := &stagedFill{active: a, expires: time.Now().Add(3 * time.Minute), validateSource: validate}
	defer func() {
		w.mu.Lock()
		a.working = false
		w.mu.Unlock()
		if staged != nil {
			staged.clear()
		}
	}()
	for _, f := range files {
		staged.files = append(staged.files, FillSourceFile{Name: f.Name, Data: append([]byte(nil), f.Data...)})
	}
	call, done := linkedFillContext(ctx, a.ctx)
	defer done()
	plan, e := a.uploader.scope.PrepareOneWayFill(call, a.folder, staged.files)
	if e != nil {
		return FillReview{}, e
	}
	id, e := nonce()
	if e != nil {
		return FillReview{}, e
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.active != a || call.Err() != nil || !w.base.stillConnected(a.base) {
		return FillReview{}, ErrDisconnected
	}
	staged.review = FillReview{ID: id, SourceName: sourceName, Plan: plan}
	w.fill = staged
	staged = nil
	copyPlan := plan
	copyPlan.Items = append([]FillItem(nil), plan.Items...)
	return FillReview{ID: id, SourceName: sourceName, Plan: copyPlan}, nil
}
func (w *UploadWorkflow) fillMatches(owner, session, id string) bool {
	return w.fill != nil && w.active != nil && w.active.owner == owner && w.active.session == session && !w.active.working &&
		w.fill.active == w.active && len(id) == 43 && subtle.ConstantTimeCompare([]byte(id), []byte(w.fill.review.ID)) == 1
}
func (w *UploadWorkflow) CancelFill(owner, session, id string) error {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.prune()
	if !w.fillMatches(owner, session, id) {
		return ErrConsent
	}
	w.clearReview()
	return nil
}

// CommitFill consumes exactly one owner-reviewed plan. It never writes a
// conflict/skip and stops later transfers on uncertainty or withdrawal.
func (w *UploadWorkflow) CommitFill(ctx context.Context, owner, session, id string) (FillReceipt, error) {
	if ctx == nil || ctx.Err() != nil {
		return FillReceipt{}, ErrConsent
	}
	w.mu.Lock()
	w.prune()
	if !w.fillMatches(owner, session, id) {
		w.mu.Unlock()
		return FillReceipt{}, ErrConsent
	}
	a, review := w.active, w.fill
	w.fill = nil
	a.working = true
	w.mu.Unlock()
	defer review.clear()
	defer func() { w.mu.Lock(); a.working = false; w.mu.Unlock() }()
	if !w.base.stillConnected(a.base) {
		return FillReceipt{}, ErrDisconnected
	}
	call, done := linkedFillContext(ctx, a.ctx)
	defer done()
	if review.validateSource != nil {
		if e := review.validateSource(call); e != nil {
			return FillReceipt{}, e
		}
	}
	journal, e := w.openCheckedJournal(a.account)
	if e != nil {
		return FillReceipt{}, e
	}
	defer journal.Close()
	out := FillReceipt{Complete: true, Items: make([]FillOutcome, 0, len(review.files))}
	halted := false
	for n, row := range review.review.Plan.Items {
		f := FillOutcome{Name: row.Name, State: row.Decision}
		if row.Decision == FillCreate {
			if halted || call.Err() != nil || !w.base.stillConnected(a.base) {
				f.State = "not-started"
				out.Complete = false
				halted = true
			} else {
				if review.validateSource != nil {
					if e := review.validateSource(call); e != nil {
						f.State = "source-changed"
						out.Complete = false
						halted = true
						out.Items = append(out.Items, f)
						continue
					}
				}
				result, e := a.uploader.CreateDurable(call, journal, a.folder, row.Name, review.files[n].Data)
				switch {
				case e == nil && !result.Historical:
					f.State = "created"
				case e == nil:
					f.State = "previously-verified"
				case errors.Is(e, ErrUploadConflict):
					f.State = FillConflict
				case errors.Is(e, ErrUploadUnconfirmed):
					f.State = "outcome-unknown"
					out.Complete = false
					halted = true
				default:
					f.State = "blocked"
					out.Complete = false
					halted = true
				}
			}
		}
		out.Items = append(out.Items, f)
	}
	return out, nil
}

func linkedFillContext(req, lease context.Context) (context.Context, context.CancelFunc) {
	ctx, cancel := context.WithTimeout(req, 60*time.Second)
	stop := context.AfterFunc(lease, cancel)
	if lease.Err() != nil {
		cancel()
	}
	return ctx, func() { stop(); cancel() }
}
