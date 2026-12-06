package cloudstorage

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"slices"
	"time"
)

type baiduFillReview struct {
	id, sourceID, source, destination string
	rows                              []BaiduCompareRow
	expires                           time.Time
}
type BaiduFillReview struct {
	ID string `json:"review"`
	BaiduCompareResult
}
type BaiduFillRow struct {
	BaiduCompareRow
	ID string `json:"id,omitempty"`
}
type BaiduFillResult struct {
	Source      string         `json:"source"`
	Destination string         `json:"destination"`
	Rows        []BaiduFillRow `json:"rows"`
}

func (c *BrowserConnection) baiduFillWork(owner string) (*browserLease, *BaiduApprovedCatalog, error) {
	l := c.lease
	if !l.owned(owner) || !c.baiduBatchWritable() {
		return nil, nil, ErrScope
	}
	cat, ok := l.reader.(*BaiduApprovedCatalog)
	if !ok || cat.folder != c.folder {
		return nil, nil, ErrScope
	}
	return l, cat, nil
}
func baiduFillInput(local []BaiduCompareFile) bool {
	if len(local) < 1 || len(local) > 4 {
		return false
	}
	total := 0
	for _, f := range local {
		total += len(f.Data)
		if len(f.Data) > BaiduUploadLimit || total > BaiduUploadLimit {
			return false
		}
	}
	return true
}

func (c *BrowserConnection) PrepareBaiduFill(ctx context.Context, owner, sourceID, source string, local []BaiduCompareFile, check func(context.Context) error) (BaiduFillReview, error) {
	if !baiduFillInput(local) || sourceID == "" || !safeName(source) || check == nil || !c.archiveBusy.CompareAndSwap(false, true) {
		return BaiduFillReview{}, ErrScope
	}
	defer c.archiveBusy.Store(false)
	c.mu.Lock()
	c.prune(c.clock())
	l, cat, e := c.baiduFillWork(owner)
	if e != nil {
		c.mu.Unlock()
		return BaiduFillReview{}, e
	}
	l.baiduFillReview = nil
	c.mu.Unlock()
	ctx, finish := browserOperation(ctx, l.ctx)
	defer finish()
	if check(ctx) != nil {
		return BaiduFillReview{}, ErrScope
	}
	rows, e := compareBaiduCatalog(ctx, cat, local)
	if e != nil {
		return BaiduFillReview{}, e
	}
	if check(ctx) != nil {
		return BaiduFillReview{}, ErrScope
	}
	// Only keep timestamps, names and digests in a short-lived same-session review.
	for i, row := range rows {
		if row.Result == "not-visible" {
			if !validBaiduUpload(row.Name, row.SHA256, row.Bytes) {
				rows[i].Result = "unverified"
			}
		}
	}
	var nonce [32]byte
	if _, e := rand.Read(nonce[:]); e != nil {
		return BaiduFillReview{}, ErrProvider
	}
	id := base64.RawURLEncoding.EncodeToString(nonce[:])
	c.mu.Lock()
	defer c.mu.Unlock()
	now := c.clock()
	if c.lease != l || ctx.Err() != nil || !now.Before(l.expires) {
		return BaiduFillReview{}, ErrScope
	}
	l.baiduFillReview = &baiduFillReview{id, sourceID, source, cat.folder, append([]BaiduCompareRow(nil), rows...), now.Add(3 * time.Minute)}
	return BaiduFillReview{id, BaiduCompareResult{Source: source, Destination: cat.folder, Rows: rows}}, nil
}

func (c *BrowserConnection) CommitBaiduFill(ctx context.Context, owner, sourceID, source, id string, local []BaiduCompareFile, authorize func(context.Context) error) (BaiduFillResult, error) {
	if !baiduFillInput(local) || len(id) != 43 || authorize == nil || !c.archiveBusy.CompareAndSwap(false, true) {
		return BaiduFillResult{}, ErrScope
	}
	defer c.archiveBusy.Store(false)
	c.mu.Lock()
	c.prune(c.clock())
	l, cat, e := c.baiduFillWork(owner)
	if e != nil {
		c.mu.Unlock()
		return BaiduFillResult{}, e
	}
	p := l.baiduFillReview
	if p == nil || subtle.ConstantTimeCompare([]byte(p.id), []byte(id)) != 1 || p.sourceID != sourceID || p.source != source || p.destination != cat.folder {
		c.mu.Unlock()
		return BaiduFillResult{}, ErrScope
	}
	l.baiduFillReview = nil
	c.mu.Unlock()
	ctx, finish := browserOperation(ctx, l.ctx)
	defer finish()
	check := func(ctx context.Context) error {
		if !c.baiduUploadReady() || ctx.Err() != nil || authorize(ctx) != nil {
			return ErrScope
		}
		c.mu.Lock()
		defer c.mu.Unlock()
		now := c.clock()
		if c.lease != l || l.reader != cat || !now.Before(l.expires) || !now.Before(p.expires) {
			return ErrScope
		}
		return nil
	}
	if check(ctx) != nil {
		return BaiduFillResult{}, ErrScope
	}
	rows, e := compareBaiduCatalog(ctx, cat, local)
	if e != nil {
		return BaiduFillResult{}, e
	}
	for i, row := range rows {
		if row.Result == "not-visible" && !validBaiduUpload(row.Name, row.SHA256, row.Bytes) {
			rows[i].Result = "unverified"
		}
	}
	// Refuse changes since the displayed review. A fresh preview can then show
	// the competing name, never silently expand the approved set of writes.
	if !slices.Equal(rows, p.rows) || check(ctx) != nil {
		return BaiduFillResult{}, ErrScope
	}
	result := BaiduFillResult{source, cat.folder, make([]BaiduFillRow, len(rows))}
	stopped := false
	for i, row := range rows {
		result.Rows[i] = BaiduFillRow{BaiduCompareRow: row}
		if row.Result != "not-visible" {
			continue
		}
		out := &result.Rows[i]
		if stopped || check(ctx) != nil {
			stopped = true
			out.Result = "not-attempted"
			continue
		}
		if e := c.baiduUpload.fence.reserveBaidu(c.baiduUpload.app, cat.folder, row.Name, row.SHA256, row.Bytes); e != nil {
			if errors.Is(e, ErrBaiduUploadReserved) {
				out.Result = "reserved"
			} else {
				out.Result = "unknown"
			}
			stopped = true
			continue
		}
		receipt, e := cat.sendBaiduUpload(ctx, row.Name, local[i].Data, row.SHA256, true, check)
		switch {
		case e != nil || check(ctx) != nil:
			out.Result = "unknown"
			stopped = true
		case receipt.Status == "stored" && receipt.Name == row.Name && receipt.SHA256 == row.SHA256:
			out.Result = "stored"
			out.ID = receipt.ID
		case receipt.Status == "conflict":
			out.Result = "conflict"
		default:
			out.Result = "unknown"
			stopped = true
		}
	}
	return result, nil
}
