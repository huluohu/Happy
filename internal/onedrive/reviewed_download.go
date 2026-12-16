package onedrive

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
)

// ReadReview binds a visible listing to its exact folder and current owner
// session. It is not a substitute for provider metadata checks on the row.
type ReadReview struct {
	Folder   string `json:"folder"`
	Revision string `json:"revision"`
}

func (r ReadReview) Valid() bool {
	if !idPattern.MatchString(r.Folder) || len(r.Revision) != 43 {
		return false
	}
	pin, err := base64.RawURLEncoding.Strict().DecodeString(r.Revision)
	return err == nil && len(pin) == sha256.Size
}

func (g *currentGrant) readRevision(session, folder string) string {
	mac := hmac.New(sha256.New, g.readKey[:])
	mac.Write([]byte("happy-onedrive-reviewed-download-v1\x00"))
	mac.Write([]byte(session))
	mac.Write([]byte{0})
	mac.Write([]byte(folder))
	return base64.RawURLEncoding.EncodeToString(mac.Sum(nil))
}

func (c *Connection) ListWithReadReview(ctx context.Context, owner, session, folder string) ([]Entry, ReadReview, error) {
	g, err := c.current(owner)
	if err != nil {
		return nil, ReadReview{}, err
	}
	if folder == "" {
		folder = g.client.folder
	}
	call, done := linkedContext(ctx, g.ctx)
	defer done()
	entries, err := g.client.List(call, folder)
	if !c.stillConnected(g) {
		return nil, ReadReview{}, ErrDisconnected
	}
	if err != nil {
		return nil, ReadReview{}, err
	}
	if session != "" && call.Err() != nil {
		return nil, ReadReview{}, ErrDisconnected
	}
	review := ReadReview{}
	if session != "" {
		review = ReadReview{Folder: folder, Revision: g.readRevision(session, folder)}
	}
	return entries, review, nil
}

// DownloadReviewed never substitutes another grant, directory, or file
// version for the selected row. Content remains read-only.
func (c *Connection) DownloadReviewed(ctx context.Context, owner, session string, review ReadReview, f Entry) (Download, error) {
	if session == "" || !review.Valid() || !ValidImportEntry(f) {
		return Download{}, ErrChanged
	}
	g, err := c.current(owner)
	if err != nil {
		return Download{}, err
	}
	if !hmac.Equal([]byte(review.Revision), []byte(g.readRevision(session, review.Folder))) {
		return Download{}, ErrDisconnected
	}
	call, done := linkedContext(ctx, g.ctx)
	defer done()
	file, err := g.client.downloadCheckedSelection(call, f.ID, review.Folder, f.Revision, &f)
	if !c.stillConnected(g) || call.Err() != nil {
		clear(file.Bytes)
		return Download{}, ErrDisconnected
	}
	return file, err
}
