package cloudstorage

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"encoding/base64"
	"os"
	"time"
)

const QuarkOwnedUploadLimit = maxBinary

type QuarkOwnedUploadIntent = quarkUploadIntent
type QuarkOwnedUploadStage = quarkUploadStage
type QuarkOwnedUploadReply = quarkUploadReply
type QuarkOwnedUploadReadback = quarkUploadReadback

// These callbacks are for explicit owned fixtures; the runtime has no wire
// serializer, URL, token, external Account API or CLI path for this writer.
type QuarkOwnedWriteFixture struct {
	CreateOnly func(context.Context, QuarkOwnedUploadStage, QuarkOwnedUploadIntent, string, []byte) (QuarkOwnedUploadReply, error)
	ReadExact  func(context.Context, string, string) (QuarkOwnedUploadReadback, error)
}
type quarkOwnedWriter struct {
	fixture QuarkOwnedWriteFixture
	journal quarkUploadJournal
}
type quarkWriteReview struct {
	nonce   string
	intent  quarkUploadIntent
	expires time.Time
}
type quarkBoundWritePeer struct {
	fixture QuarkOwnedWriteFixture
	active  func() bool
}

func (p quarkBoundWritePeer) createOnly(ctx context.Context, s quarkUploadStage, a quarkUploadIntent, token string, d []byte) (quarkUploadReply, error) {
	if ctx.Err() != nil || !p.active() {
		return quarkUploadReply{}, ErrScope
	}
	result, e := p.fixture.CreateOnly(ctx, s, a, token, d)
	if ctx.Err() != nil || !p.active() {
		return quarkUploadReply{}, ErrScope
	}
	return result, e
}
func (p quarkBoundWritePeer) readExact(ctx context.Context, folder, file string) (quarkUploadReadback, error) {
	if ctx.Err() != nil || !p.active() {
		return quarkUploadReadback{}, ErrScope
	}
	result, e := p.fixture.ReadExact(ctx, folder, file)
	if ctx.Err() != nil || !p.active() {
		clear(result.Data)
		return quarkUploadReadback{}, ErrScope
	}
	return result, e
}

// NewQuarkOwnedWriteBrowser can only be assembled explicitly for a fixture.
// A separately retained directory identity is mandatory: a cold copy with the
// same marker cannot acquire write authority. Nothing here enrolls a new root.
func NewQuarkOwnedWriteBrowser(folder, label, scratch string, digests map[string][32]byte, run QuarkOwnedRunner, journalDir, journalIdentity, profile string, original os.FileInfo, w QuarkOwnedWriteFixture) (*QuarkOwnedBrowser, error) {
	before, err := os.Lstat(journalDir)
	if err != nil || original == nil || !os.SameFile(before, original) || w.CreateOnly == nil || w.ReadExact == nil {
		return nil, ErrScope
	}
	c, e := NewQuarkOwnedBrowser(folder, label, scratch, digests, run)
	if e != nil {
		return nil, e
	}
	j, e := openQuarkOwnedJournal(journalDir, journalIdentity, profile)
	if e != nil {
		return nil, e
	}
	// Match the anchored descriptor itself, not another stat of the path.
	pin, ok := j.(interface{ sameRoot(os.FileInfo) bool })
	if !ok || !pin.sameRoot(original) {
		if closer, ok := j.(interface{ close() }); ok {
			closer.close()
		}
		return nil, ErrScope
	}
	c.write = &quarkOwnedWriter{w, j}
	return c, nil
}
func (c *QuarkOwnedBrowser) PrepareQuarkUpload(ctx context.Context, owner, name, digest string, size int) (string, error) {
	if ctx == nil || ctx.Err() != nil || c.write == nil {
		return "", ErrScope
	}
	a := quarkUploadIntent{c.folder, name, size, digest}
	if !a.valid() {
		return "", ErrInvalid
	}
	var raw [32]byte
	if _, e := rand.Read(raw[:]); e != nil {
		return "", ErrProvider
	}
	n := base64.RawURLEncoding.EncodeToString(raw[:])
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.reference == nil || c.owner != owner || !c.reference.connected() || ctx.Err() != nil {
		return "", ErrScope
	}
	c.review = &quarkWriteReview{n, a, time.Now().Add(2 * time.Minute)}
	return n, nil
}
func (c *QuarkOwnedBrowser) CommitQuarkUpload(ctx context.Context, owner, nonce string, data []byte, active func() bool) (out QuarkOwnedUploadResult, err error) {
	if ctx == nil || ctx.Err() != nil || c.write == nil || active == nil || !active() || !c.op.TryLock() {
		return out, ErrScope
	}
	defer c.op.Unlock()
	c.mu.Lock()
	q := c.reference
	r := c.review
	if q == nil || c.owner != owner || r == nil || !time.Now().Before(r.expires) ||
		subtle.ConstantTimeCompare([]byte(nonce), []byte(r.nonce)) != 1 {
		c.mu.Unlock()
		return out, ErrScope
	}
	c.review = nil
	c.mu.Unlock()
	out = QuarkOwnedUploadResult{State: "not-started", Name: r.intent.Name}
	if !quarkUploadMatches(data, r.intent) {
		return out, nil
	}
	if !c.write.journal.vacant(r.intent) {
		out.State = "unknown"
		return out, nil
	}
	live := func() bool {
		c.mu.Lock()
		ok := c.reference == q && c.owner == owner && q.connected()
		c.mu.Unlock()
		return ok && active()
	}
	err = q.operation(ctx, func(call context.Context, l *quarkCDNLease) error {
		if l.folder != r.intent.Folder || !live() {
			return ErrScope
		}
		cat, e := q.browseCurrent(call, l)
		if e != nil || cat.Coverage != AuthorizedSubset || !live() || call.Err() != nil {
			return ErrScope
		}
		out = runQuarkOwnedUpload(call, r.intent, cat.Entries, data, c.write.journal, quarkBoundWritePeer{c.write.fixture, live})
		return nil
	})
	return
}
func (c *QuarkOwnedBrowser) CheckQuarkUpload(ctx context.Context, owner, name string, active func() bool) (out QuarkOwnedUploadResult, err error) {
	if ctx == nil || ctx.Err() != nil || c.write == nil || active == nil || !active() || !reference115ValidName(name) || !c.op.TryLock() {
		return out, ErrScope
	}
	defer c.op.Unlock()
	c.mu.Lock()
	q := c.reference
	owns := q != nil && c.owner == owner
	c.mu.Unlock()
	if !owns {
		return out, ErrScope
	}
	out = QuarkOwnedUploadResult{State: "unknown", Name: name}
	live := func() bool {
		c.mu.Lock()
		ok := c.reference == q && c.owner == owner && q.connected()
		c.mu.Unlock()
		return ok && active()
	}
	err = q.operation(ctx, func(call context.Context, l *quarkCDNLease) error {
		if l.folder != c.folder || !live() {
			return ErrScope
		}
		if b, e := c.write.journal.find(c.folder, name); e == nil {
			out = checkQuarkOwnedUpload(call, b, quarkBoundWritePeer{c.write.fixture, live})
			if out.State == "verified" && c.write.journal.finalize(quarkTerminalReceipt{b.Intent, "verified", b.File}) != nil {
				out.State, out.SHA256 = "unknown", ""
			}
		}
		return nil
	})
	return
}
