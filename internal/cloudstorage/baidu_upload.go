package cloudstorage

import (
	"bytes"
	"context"
	"crypto/md5"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"mime/multipart"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"
)

// Use conservative 4 MiB blocks, including for non-premium accounts. The
// entire approved payload is bounded by the existing verified-download limit.
const baiduUploadPartSize = 4 << 20
const BaiduUploadLimit = maxBinary

var ErrBaiduUploadUncertain = errors.New("baidu upload outcome requires reconciliation")
var ErrBaiduUploadReserved = errors.New("baidu filename has a prior durable attempt")

type baiduPriorAttempt uint8

const (
	baiduPriorUnavailable baiduPriorAttempt = iota // Failed custody, unreadable or malformed.
	baiduPriorAbsent                               // No record in the original journal.
	baiduPriorExact                                // Existing canonical record matches selected local bytes.
	baiduPriorDifferent                            // Existing canonical record binds other local bytes.
)

type baiduUploadFence interface {
	bound() bool
	lookupPriorBaidu(app, folder, name, digest string, size int) baiduPriorAttempt
	priorExactBaidu(app, folder, name, digest string, size int) bool
	reserveBaidu(app, folder, name, digest string, size int) error
}
type baiduBrowserUpload struct {
	app         string
	fence       baiduUploadFence
	manualOnly  bool
	currentData func() bool
}
type baiduUploadReview struct {
	ticket       [32]byte
	name, digest string
	size         int
	expires      time.Time
}
type BaiduUploadReceipt struct {
	Status string `json:"status"`
	ID     string `json:"id,omitempty"`
	Name   string `json:"name,omitempty"`
	SHA256 string `json:"sha256,omitempty"`
}

func validBaiduUploadName(name string) bool {
	return safeName(name) && name != "." && name != ".." && len(name) <= 200 && strings.TrimSpace(name) == name && !strings.ContainsAny(name, "/\\")
}

func validBaiduUploadIdentity(name, digest string) bool {
	if !validBaiduUploadName(name) || len(digest) != 2*sha256.Size || strings.ToLower(digest) != digest {
		return false
	}
	b, e := hex.DecodeString(digest)
	return e == nil && len(b) == sha256.Size
}

func validBaiduUpload(name, digest string, size int) bool {
	return size > 0 && size <= BaiduUploadLimit && validBaiduUploadIdentity(name, digest)
}

// ValidBaiduUploadJournalIdentity recognizes the explicitly provisioned marker.
func ValidBaiduUploadJournalIdentity(s string) bool {
	if len(s) != 64 || s == strings.Repeat("0", 64) {
		return false
	}
	_, err := hex.DecodeString(s)
	return err == nil && s == strings.ToLower(s)
}

func NewBaiduDirectoryUploadBrowser(id, secret, callback, folder, journal, journalIdentity, fingerprint string, audited ...http.RoundTripper) (*BrowserConnection, error) {
	c, e := NewBaiduDirectoryBrowser(id, secret, callback, folder, audited...)
	if e != nil {
		return nil, e
	}
	f, e := openBaiduUploadFence(journal, journalIdentity, fingerprint)
	if e != nil {
		return nil, e
	}
	c.baiduUpload = &baiduBrowserUpload{app: id, fence: f}
	return c, nil
}

// NewBaiduRelayedManualUploadBrowser enables only explicit add-only uploads.
func NewBaiduRelayedManualUploadBrowser(id, secret, callback, folder, relay, journal, journalIdentity, fingerprint string, currentData func() bool, audited ...http.RoundTripper) (*BrowserConnection, error) {
	return newBaiduRelayedUploadBrowser(id, secret, callback, folder, relay, journal, journalIdentity, fingerprint, currentData, false, audited...)
}

// NewBaiduRelayedSyncBrowser is an explicit additional opt-in. All relayed
// uploads remain add-only, including individual uploads in the sync profile.
func NewBaiduRelayedSyncBrowser(id, secret, callback, folder, relay, journal, journalIdentity, fingerprint string, currentData func() bool, audited ...http.RoundTripper) (*BrowserConnection, error) {
	return newBaiduRelayedUploadBrowser(id, secret, callback, folder, relay, journal, journalIdentity, fingerprint, currentData, true, audited...)
}

func newBaiduRelayedUploadBrowser(id, secret, callback, folder, relay, journal, journalIdentity, fingerprint string, currentData func() bool, sync bool, audited ...http.RoundTripper) (*BrowserConnection, error) {
	if currentData == nil || !currentData() {
		return nil, ErrScope
	}
	c, err := NewBaiduRelayedDirectoryBrowser(id, secret, callback, folder, relay, audited...)
	if err != nil {
		return nil, err
	}
	f, err := openBaiduUploadFence(journal, journalIdentity, fingerprint)
	if err != nil {
		return nil, err
	}
	c.baiduUpload = &baiduBrowserUpload{app: id, fence: f, manualOnly: !sync, currentData: currentData}
	return c, nil
}

func (c *BrowserConnection) PrepareBaiduUpload(owner, expectedGrant, name, digest string, size int) (string, error) {
	if !c.baiduUploadReady() || !validBaiduUpload(name, digest, size) {
		return "", ErrInvalid
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	now := c.clock()
	c.prune(now)
	l := c.lease
	if !l.owned(owner) || l.reader == nil ||
		(expectedGrant != "" && subtle.ConstantTimeCompare([]byte(l.baiduDirectoryGrant), []byte(expectedGrant)) != 1) {
		return "", ErrScope
	}
	var raw [32]byte
	if _, e := rand.Read(raw[:]); e != nil {
		return "", ErrProvider
	}
	key := base64.RawURLEncoding.EncodeToString(raw[:])
	l.baiduUploadReview = &baiduUploadReview{sha256.Sum256([]byte(key)), name, digest, size, now.Add(2 * time.Minute)}
	return key, nil
}
func (c *BrowserConnection) CommitBaiduUpload(ctx context.Context, owner, key string, data []byte) (BaiduUploadReceipt, error) {
	if !c.baiduUploadReady() || len(key) != 43 || len(data) < 1 || len(data) > BaiduUploadLimit {
		return BaiduUploadReceipt{}, ErrInvalid
	}
	if !c.archiveBusy.CompareAndSwap(false, true) {
		return BaiduUploadReceipt{}, ErrIncomplete
	}
	defer c.archiveBusy.Store(false)
	fileSum := sha256.Sum256(data)
	c.mu.Lock()
	now := c.clock()
	c.prune(now)
	l := c.lease
	if !l.owned(owner) || l.baiduUploadReview == nil {
		c.mu.Unlock()
		return BaiduUploadReceipt{}, ErrScope
	}
	review := l.baiduUploadReview
	keySum := sha256.Sum256([]byte(key))
	if subtle.ConstantTimeCompare(review.ticket[:], keySum[:]) != 1 {
		c.mu.Unlock()
		return BaiduUploadReceipt{}, ErrScope
	}
	l.baiduUploadReview = nil
	if !now.Before(review.expires) || len(data) != review.size || hex.EncodeToString(fileSum[:]) != review.digest {
		c.mu.Unlock()
		return BaiduUploadReceipt{}, ErrScope
	}
	reader, ok := l.reader.(*BaiduApprovedCatalog)
	remaining := l.expires.Sub(now)
	c.mu.Unlock()
	if !ok {
		return BaiduUploadReceipt{}, ErrScope
	}
	holder, done := browserOperation(ctx, l.ctx)
	defer done()
	holder, cancel := context.WithTimeout(holder, min(remaining, 65*time.Second))
	defer cancel()
	if holder.Err() != nil {
		return BaiduUploadReceipt{}, ErrScope
	}
	if e := c.baiduUpload.fence.reserveBaidu(c.baiduUpload.app, reader.folder, review.name, review.digest, review.size); e != nil {
		if errors.Is(e, ErrBaiduUploadReserved) {
			return BaiduUploadReceipt{Status: "reserved"}, nil
		}
		return BaiduUploadReceipt{}, e
	}
	result, e := reader.sendBaiduUpload(holder, review.name, data, review.digest, c.baiduUpload.currentData != nil, func(ctx context.Context) error {
		if !c.baiduUploadReady() {
			return ErrScope
		}
		return ctx.Err()
	})
	c.mu.Lock()
	valid := holder.Err() == nil && c.lease == l && c.clock().Before(l.expires)
	c.mu.Unlock()
	if e != nil || !valid {
		return BaiduUploadReceipt{Status: "unknown"}, nil
	}
	return result, nil
}

func (c *BaiduApprovedCatalog) baiduUploadRequest(ctx context.Context, origin, endpoint string, q url.Values, mime string, body []byte, out any) error {
	if ctx.Err() != nil {
		return ErrBaiduUploadUncertain
	}
	q.Set("access_token", c.token)
	req, e := http.NewRequestWithContext(ctx, http.MethodPost, origin+endpoint+"?"+q.Encode(), bytes.NewReader(body))
	if e != nil {
		return ErrBaiduUploadUncertain
	}
	req.GetBody = nil
	req.Header.Set("Content-Type", mime)
	req.Header.Set("Accept-Encoding", "identity")
	r, e := c.http.Do(req)
	if e != nil {
		return ErrBaiduUploadUncertain
	}
	if e = readJSON(r, out); e != nil {
		return ErrBaiduUploadUncertain
	}
	return nil
}
func (c *BaiduApprovedCatalog) uploadBaidu(ctx context.Context, name string, data []byte, digest string) (BaiduUploadReceipt, error) {
	return c.sendBaiduUpload(ctx, name, data, digest, false, ctxAliveBaidu)
}

func ctxAliveBaidu(ctx context.Context) error { return ctx.Err() }

func (c *BaiduApprovedCatalog) sendBaiduUpload(ctx context.Context, name string, data []byte, digest string, noRename bool, gate func(context.Context) error) (BaiduUploadReceipt, error) {
	if !validBaiduUpload(name, digest, len(data)) {
		return BaiduUploadReceipt{}, ErrInvalid
	}
	empty := BaiduUploadReceipt{}
	parts, sums := baiduUploadBlocks(data)
	block, _ := json.Marshal(sums)
	remote := c.folder + "/" + name
	// Names currently visible in the directory are never accepted as a
	// successful newly created identity. Listing is not a global absence proof.
	previous, e := c.List(ctx)
	if errors.Is(e, ErrBaiduGrant) {
		return empty, e
	}
	if e != nil {
		return empty, ErrBaiduUploadUncertain
	}
	priorIDs := make(map[string]bool, len(previous.Entries))
	for _, row := range previous.Entries {
		priorIDs[row.ID] = true
		if noRename && baiduCompareKey(row.Name) == baiduCompareKey(name) {
			return BaiduUploadReceipt{Status: "conflict"}, nil
		}
	}
	rtype := "1"
	if noRename {
		rtype = "0"
	}
	if gate(ctx) != nil {
		return empty, ErrScope
	}
	values := url.Values{"path": {remote}, "size": {strconv.Itoa(len(data))}, "block_list": {string(block)}, "isdir": {"0"}, "rtype": {rtype}, "autoinit": {"1"}}
	const endpoint = "/rest/2.0/xpan/file"
	const form = "application/x-www-form-urlencoded"
	var pre struct {
		Errno  *int   `json:"errno"`
		Type   int    `json:"return_type"`
		ID     string `json:"uploadid"`
		Needed []int  `json:"block_list"`
	}
	e = c.baiduUploadRequest(ctx, c.base, endpoint, url.Values{"method": {"precreate"}}, form, []byte(values.Encode()), &pre)
	// A rejected XPan write grant ends this lease. Keep uncertainty as
	// well: the reservation is durable and no retry is authorized.
	if e == nil && baiduGrantRejected(pre.Errno) {
		return empty, errors.Join(ErrBaiduUploadUncertain, ErrBaiduGrant)
	}
	// Instant-create cannot safely be inferred or replayed without a created object ID.
	if e != nil || pre.Errno == nil || *pre.Errno != 0 || pre.Type != 1 || len(pre.ID) > 512 || !bearer.MatchString(pre.ID) {
		return empty, ErrBaiduUploadUncertain
	}
	needed, ok := baiduNeededParts(pre.Needed, len(parts))
	if !ok {
		return empty, ErrBaiduUploadUncertain
	}
	for _, index := range needed {
		if gate(ctx) != nil {
			return empty, ErrBaiduUploadUncertain
		}
		if e := c.uploadBaiduPart(ctx, remote, pre.ID, index, parts[index], sums[index]); e != nil {
			return empty, e
		}
	}
	if gate(ctx) != nil {
		return empty, ErrBaiduUploadUncertain
	}
	values.Del("autoinit")
	values.Set("uploadid", pre.ID)
	var made struct {
		Errno *int        `json:"errno"`
		ID    json.Number `json:"fs_id"`
		Path  string      `json:"path"`
		Size  *int        `json:"size"`
		IsDir *int        `json:"isdir"`
	}
	e = c.baiduUploadRequest(ctx, c.base, endpoint, url.Values{"method": {"create"}}, form, []byte(values.Encode()), &made)
	if e == nil && baiduGrantRejected(made.Errno) {
		return empty, errors.Join(ErrBaiduUploadUncertain, ErrBaiduGrant)
	}
	if e != nil || made.Errno == nil || *made.Errno != 0 || made.Size == nil || *made.Size != len(data) || made.IsDir == nil || *made.IsDir != 0 {
		return empty, ErrBaiduUploadUncertain
	}
	if priorIDs[made.ID.String()] || noRename && made.Path != remote {
		return empty, ErrBaiduUploadUncertain
	}
	verified, e := c.Download(ctx, made.ID.String())
	defer clear(verified.Data)
	if errors.Is(e, ErrBaiduGrant) {
		// A possibly created file still needs reconciliation; losing consent
		// while verifying it must not erase the uncertainty or the revocation.
		return empty, errors.Join(ErrBaiduUploadUncertain, e)
	}
	if e != nil || made.Path != c.folder+"/"+verified.Entry.Name || !bytes.Equal(verified.Data, data) || verified.SHA256 != digest || gate(ctx) != nil {
		return empty, ErrBaiduUploadUncertain
	}
	return BaiduUploadReceipt{Status: "stored", ID: verified.Entry.ID, Name: verified.Entry.Name, SHA256: digest}, nil
}

func baiduUploadBlocks(data []byte) (parts [][]byte, sums []string) {
	for len(data) > 0 {
		size := min(len(data), baiduUploadPartSize)
		part := data[:size:size]
		parts = append(parts, part)
		md := md5.Sum(part) // The provider uses per-block MD5; verify full SHA-256 after creation.
		sums = append(sums, hex.EncodeToString(md[:]))
		data = data[size:]
	}
	return
}

func baiduNeededParts(needed []int, size int) ([]int, bool) {
	if needed == nil || size < 1 || size > BaiduUploadLimit/baiduUploadPartSize || len(needed) > size {
		return nil, false
	}
	seen := make([]bool, size)
	for _, index := range needed {
		if index < 0 || index >= size || seen[index] {
			return nil, false
		}
		seen[index] = true
	}
	ordered := slices.Clone(needed)
	slices.Sort(ordered)
	return ordered, true
}

func (c *BaiduApprovedCatalog) uploadBaiduPart(ctx context.Context, remote, uploadID string, index int, data []byte, digest string) error {
	if ctx.Err() != nil {
		return ErrBaiduUploadUncertain
	}
	var body bytes.Buffer
	body.Grow(len(data) + 512)
	defer func() { clear(body.Bytes()) }()
	multi := multipart.NewWriter(&body)
	w, e := multi.CreateFormFile("file", "file")
	if e != nil {
		return ErrBaiduUploadUncertain
	}
	if _, e = w.Write(data); e != nil {
		return ErrBaiduUploadUncertain
	}
	if e = multi.Close(); e != nil {
		return ErrBaiduUploadUncertain
	}
	var slice struct {
		Errno     json.RawMessage `json:"errno"`
		MD5       string          `json:"md5"`
		RequestID json.Number     `json:"request_id"`
		ErrorCode json.RawMessage `json:"error_code"`
		ErrorNo   json.RawMessage `json:"error_no"`
		Error     json.RawMessage `json:"error"`
	}
	q := url.Values{"method": {"upload"}, "type": {"tmpfile"}, "path": {remote}, "uploadid": {uploadID}, "partseq": {strconv.Itoa(index)}}
	e = c.baiduUploadRequest(ctx, baiduDownloadOrigin, "/rest/2.0/pcs/superfile2", q, multi.FormDataContentType(), body.Bytes(), &slice)
	if e != nil || slice.ErrorCode != nil || slice.ErrorNo != nil || slice.Error != nil {
		return ErrBaiduUploadUncertain
	}
	if slice.Errno != nil {
		var errno *int
		if json.Unmarshal(slice.Errno, &errno) != nil || errno == nil {
			return ErrBaiduUploadUncertain
		}
		if baiduGrantRejected(errno) {
			// The original reservation is still uncertain. Stop before create;
			// authorization loss cannot authorize a repeat of the part or job.
			return errors.Join(ErrBaiduUploadUncertain, ErrBaiduGrant)
		}
		if *errno != 0 {
			return ErrBaiduUploadUncertain
		}
	} else {
		// The PCS part receipt may contain only the part digest and request
		// ID. This is not a final file receipt and cannot authorize replay.
		id := slice.RequestID.String()
		if len(id) < 1 || len(id) > 32 || strings.Trim(id, "0123456789") != "" || strings.Trim(id, "0") == "" {
			return ErrBaiduUploadUncertain
		}
	}
	if strings.ToLower(slice.MD5) != digest {
		return ErrBaiduUploadUncertain
	}
	return nil
}
