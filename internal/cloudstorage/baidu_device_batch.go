package cloudstorage

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"slices"
	"time"
)

const BaiduDeviceBatchFiles = 4
const BaiduDeviceBatchLimit = 32 << 20

type BaiduDeviceBatchItem struct {
	Name   string `json:"name"`
	SHA256 string `json:"sha256"`
	Size   int    `json:"size"`
}

type BaiduDeviceBatchReview struct {
	Review string                 `json:"review"`
	Folder string                 `json:"folder"`
	Items  []BaiduDeviceBatchItem `json:"items"`
}

type BaiduDeviceBatchRow struct {
	Name   string `json:"name"`
	Status string `json:"status"`
	ID     string `json:"id,omitempty"`
	SHA256 string `json:"sha256,omitempty"`
}

type BaiduDeviceBatchReceipt struct {
	Rows         []BaiduDeviceBatchRow `json:"rows"`
	Stopped      bool                  `json:"stopped"`
	GrantExpired bool                  `json:"grantExpired"`
}

type baiduDeviceBatchReview struct {
	key     [32]byte
	folder  string
	items   []BaiduDeviceBatchItem
	expires time.Time
}

func validBaiduDeviceBatch(items []BaiduDeviceBatchItem) bool {
	if len(items) < 1 || len(items) > BaiduDeviceBatchFiles {
		return false
	}
	seen := make(map[string]bool, len(items))
	total := 0
	for _, item := range items {
		if !validBaiduUpload(item.Name, item.SHA256, item.Size) {
			return false
		}
		key := baiduCompareKey(item.Name)
		total += item.Size
		if seen[key] || total > BaiduDeviceBatchLimit {
			return false
		}
		seen[key] = true
	}
	return true
}

// PrepareBaiduDeviceBatch is local only; a review cannot check remote presence,
// reserve a name, or write. It freezes the order used to frame the binary body.
func (c *BrowserConnection) PrepareBaiduDeviceBatch(owner string, items []BaiduDeviceBatchItem) (BaiduDeviceBatchReview, error) {
	if c.provider != "baidu" || c.openDirectory == nil || !validBaiduDeviceBatch(items) {
		return BaiduDeviceBatchReview{}, ErrInvalid
	}
	if !c.baiduBatchWritable() {
		return BaiduDeviceBatchReview{}, ErrScope
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	now := c.clock()
	c.prune(now)
	l := c.lease
	if !l.owned(owner) {
		return BaiduDeviceBatchReview{}, ErrScope
	}
	reader, ok := l.reader.(*BaiduApprovedCatalog)
	if !ok || reader.folder == "" || reader.folder != c.folder {
		return BaiduDeviceBatchReview{}, ErrScope
	}
	var raw [32]byte
	if _, err := rand.Read(raw[:]); err != nil {
		return BaiduDeviceBatchReview{}, ErrProvider
	}
	key := base64.RawURLEncoding.EncodeToString(raw[:])
	l.baiduDeviceBatchReview = &baiduDeviceBatchReview{
		key: sha256.Sum256([]byte(key)), folder: reader.folder,
		items: slices.Clone(items), expires: minTimeBaidu(l.expires, now.Add(3*time.Minute)),
	}
	return BaiduDeviceBatchReview{Review: key, Folder: reader.folder, Items: slices.Clone(items)}, nil
}

func minTimeBaidu(a, b time.Time) time.Time {
	if a.Before(b) {
		return a
	}
	return b
}

// CommitBaiduDeviceBatch takes one body containing files in reviewed order.
// Authenticate every slice before any remote or journal operation. Files are
// independent, and the first uncertain or prior operation stops the batch.
func (c *BrowserConnection) CommitBaiduDeviceBatch(ctx context.Context, owner, key string, data []byte, authorize func(context.Context) error) (BaiduDeviceBatchReceipt, error) {
	var out BaiduDeviceBatchReceipt
	if c.provider != "baidu" || c.openDirectory == nil || ctx == nil || authorize == nil || len(key) != 43 || len(data) == 0 || len(data) > BaiduDeviceBatchLimit {
		return out, ErrInvalid
	}
	if !c.baiduBatchWritable() || !c.archiveBusy.CompareAndSwap(false, true) {
		return out, ErrScope
	}
	defer c.archiveBusy.Store(false)
	c.mu.Lock()
	now := c.clock()
	c.prune(now)
	l := c.lease
	if !l.owned(owner) || l.baiduDeviceBatchReview == nil {
		c.mu.Unlock()
		return out, ErrScope
	}
	review := l.baiduDeviceBatchReview
	actualKey := sha256.Sum256([]byte(key))
	if subtle.ConstantTimeCompare(review.key[:], actualKey[:]) != 1 {
		c.mu.Unlock()
		return out, ErrScope
	}
	l.baiduDeviceBatchReview = nil
	reader, ok := l.reader.(*BaiduApprovedCatalog)
	c.mu.Unlock()
	if !ok || reader.folder != review.folder || !now.Before(review.expires) {
		return out, ErrScope
	}
	parts := make([][]byte, 0, len(review.items))
	rest := data
	for _, item := range review.items {
		if len(rest) < item.Size {
			return out, ErrInvalid
		}
		part := rest[:item.Size:item.Size]
		sum := sha256.Sum256(part)
		if hex.EncodeToString(sum[:]) != item.SHA256 {
			return out, ErrInvalid
		}
		parts = append(parts, part)
		rest = rest[item.Size:]
	}
	if len(rest) != 0 {
		return out, ErrInvalid
	}

	call, stop := browserOperation(ctx, l.ctx)
	defer stop()
	call, cancel := context.WithDeadline(call, review.expires)
	defer cancel()
	check := func(ctx context.Context) error {
		if ctx.Err() != nil || !c.baiduBatchWritable() || authorize(ctx) != nil || ctx.Err() != nil {
			return ErrScope
		}
		c.mu.Lock()
		defer c.mu.Unlock()
		if c.lease != l || l.reader != reader || !c.clock().Before(review.expires) || l.ctx.Err() != nil {
			return ErrScope
		}
		return nil
	}
	// Bind the same gates even to metadata/list/body reads inside the uploader.
	call = context.WithValue(call, baiduScheduledGuardKey{}, func() bool { return check(call) == nil })
	retire := func() bool {
		c.mu.Lock()
		defer c.mu.Unlock()
		if c.lease != l {
			return false
		}
		c.clear()
		return true
	}
	if check(call) != nil {
		return out, ErrScope
	}
	view, err := stableBaiduRoster(call, reader)
	if errors.Is(err, ErrBaiduGrant) {
		if retire() {
			return out, err
		}
		return out, ErrScope
	}
	if err != nil {
		return out, err
	}
	if check(call) != nil {
		return out, ErrScope
	}
	names := make(map[string]bool, len(view.Entries))
	for _, row := range view.Entries {
		names[baiduCompareKey(row.Name)] = true
	}
	out.Rows = make([]BaiduDeviceBatchRow, len(review.items))
	for i, item := range review.items {
		out.Rows[i] = BaiduDeviceBatchRow{Name: item.Name, Status: "not-attempted"}
	}
	for i, item := range review.items {
		if check(call) != nil {
			out.Stopped = true
			break
		}
		row := &out.Rows[i]
		fence := c.baiduUpload.fence
		app := c.baiduUpload.app
		// A visible name does not resolve an earlier write with no receipt.
		if fence.priorExactBaidu(app, review.folder, item.Name, item.SHA256, item.Size) {
			row.Status = "prior-reservation"
			out.Stopped = true
			break
		}
		if names[baiduCompareKey(item.Name)] {
			row.Status = "conflict"
			continue
		}
		if check(call) != nil {
			out.Stopped = true
			break
		}
		if err := fence.reserveBaidu(app, review.folder, item.Name, item.SHA256, item.Size); err != nil {
			// Not all journal refusals prove a previous exact reservation.
			row.Status = "unknown"
			out.Stopped = true
			break
		}
		if check(call) != nil {
			out.Stopped = true
			break
		}
		receipt, err := reader.sendBaiduUpload(call, item.Name, parts[i], item.SHA256, true, check)
		if errors.Is(err, ErrBaiduGrant) {
			out.GrantExpired = retire()
			if errors.Is(err, ErrBaiduUploadUncertain) {
				row.Status = "unknown"
			}
			out.Stopped = true
			break
		}
		switch {
		case err == nil && receipt.Status == "stored" && receipt.Name == item.Name &&
			receipt.SHA256 == item.SHA256 && receipt.ID != "":
			row.Status, row.ID, row.SHA256 = "stored", receipt.ID, receipt.SHA256
		case err == nil && receipt.Status == "conflict":
			row.Status = "conflict"
		default:
			row.Status = "unknown"
			out.Stopped = true
		}
		if out.Stopped {
			break
		}
	}
	return out, nil
}
