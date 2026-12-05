package onedrive

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"happy.local/happy/internal/cloudstorage"
	"time"
)

type fileImportReview struct {
	session    string
	key, proof [32]byte
	expires    time.Time
}

func ValidImportEntry(f Entry) bool {
	rev, e := hex.DecodeString(f.Revision)
	return !f.Folder && idPattern.MatchString(f.ID) && f.Size >= 0 && f.Size <= 16<<20 && f.Name != "" && len(rev) == 32 && e == nil && hex.EncodeToString(rev) == f.Revision
}

func (c *Connection) PrepareFileImport(owner, session string, proof [32]byte) (string, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.prune()
	if c.active == nil || owner == "" || c.active.owner != owner || session == "" {
		return "", ErrDisconnected
	}
	var raw [32]byte
	if _, e := rand.Read(raw[:]); e != nil {
		return "", ErrConsent
	}
	ticket := base64.RawURLEncoding.EncodeToString(raw[:])
	c.active.importReview = &fileImportReview{session, sha256.Sum256([]byte(ticket)), proof, time.Now().Add(2 * time.Minute)}
	return ticket, nil
}
func (c *Connection) WithFileImport(ctx context.Context, owner, session, key string, proof [32]byte, folder string, f Entry, use func(context.Context, cloudstorage.Download) error) error {
	if !ValidImportEntry(f) || len(key) != 43 || use == nil || (folder != "" && !idPattern.MatchString(folder)) {
		return ErrConsent
	}
	if !c.exportBusy.CompareAndSwap(false, true) {
		return ErrConnectionBusy
	}
	defer c.exportBusy.Store(false)
	c.mu.Lock()
	c.prune()
	g := c.active
	if g == nil || owner == "" || g.owner != owner || g.importReview == nil || g.importReview.session != session {
		c.mu.Unlock()
		return ErrDisconnected
	}
	review := g.importReview
	digest := sha256.Sum256([]byte(key))
	if subtle.ConstantTimeCompare(review.key[:], digest[:]) != 1 {
		c.mu.Unlock()
		return ErrConsent
	}
	g.importReview = nil
	c.mu.Unlock()
	if !time.Now().Before(review.expires) || subtle.ConstantTimeCompare(review.proof[:], proof[:]) != 1 {
		return ErrConsent
	}
	if folder == "" {
		folder = g.client.folder
	}
	call, cancel := context.WithTimeout(ctx, 60*time.Second)
	stop := context.AfterFunc(g.ctx, cancel)
	defer func() { stop(); cancel() }()
	if g.ctx.Err() != nil || call.Err() != nil {
		return ErrDisconnected
	}
	want := cloudstorage.Entry{ID: f.ID, Name: f.Name, Kind: cloudstorage.KindBinary, Version: f.Revision, Bytes: f.Size}
	reader := folderExportReader{g.client, folder, map[string]cloudstorage.Entry{f.ID: want}}
	fetched, e := reader.Download(call, f.ID)
	defer clear(fetched.Data)
	if e != nil {
		return e
	}
	if !c.stillConnected(g) || call.Err() != nil {
		return ErrDisconnected
	}
	return use(call, fetched)
}
