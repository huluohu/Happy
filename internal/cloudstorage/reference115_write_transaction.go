package cloudstorage

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
)

// A fixture must implement an atomic directory-name exclusion at publication.
// A temporary object address, HTTP transfer result or digest alone cannot
// establish that the intended directory entry was published by this attempt.
type reference115WritePeer interface {
	stage(context.Context, reference115Attempt, []byte) error
	publishAbsent(context.Context, reference115Attempt) error
	lookupAttempt(context.Context, reference115Attempt) (reference115Publication, error)
	readPublished(context.Context, reference115Publication) (Download, error)
}
type reference115Publication struct {
	Attempt string `json:"attempt"`
	Folder  string `json:"folder"`
	Entry   Entry  `json:"entry"`
}

var err115DirectoryNameConflict = errors.New("directory name already held")
var err115CallbackNotConfirmed = errors.New("transferred bytes do not have a confirmed callback")

type Reference115WriteResult struct {
	Name   string `json:"name"`
	State  string `json:"state"`
	SHA256 string `json:"sha256,omitempty"`
}

func runReference115Create(ctx context.Context, j reference115AttemptJournal, peer reference115WritePeer, a reference115Attempt, data []byte) Reference115WriteResult {
	out := Reference115WriteResult{Name: a.Name, State: "not-started"}
	if j == nil || !j.current() || peer == nil || !a.valid() || ctx.Err() != nil || len(data) != a.Size {
		return out
	}
	sum := sha256.Sum256(data)
	if hex.EncodeToString(sum[:]) != a.Digest {
		return out
	}
	out.State = "unknown"
	// No retry if allocation, callback, or publication might have happened.
	if j.reserve(a) != nil || !j.current() || ctx.Err() != nil {
		return out
	}
	if peer.stage(ctx, a, data) != nil || !j.current() || ctx.Err() != nil {
		return out
	}
	if e := peer.publishAbsent(ctx, a); e != nil {
		if errors.Is(e, err115DirectoryNameConflict) {
			out.State = "kept"
		}
		return out
	}
	return verifyReference115Create(ctx, peer, a)
}

func reconcileReference115Create(ctx context.Context, j reference115AttemptJournal, peer reference115WritePeer, folder, name string) Reference115WriteResult {
	out := Reference115WriteResult{Name: name, State: "unknown"}
	if j == nil || !j.current() || peer == nil || ctx.Err() != nil {
		return out
	}
	attempt, e := j.find(folder, name)
	if e != nil || !j.current() || !attempt.valid() {
		return out
	}
	// Reconciliation has no mutation path. A missing result remains unknown
	// and does not invalidate the persistent reservation.
	return verifyReference115Create(ctx, peer, attempt)
}

func verifyReference115Create(ctx context.Context, peer reference115WritePeer, a reference115Attempt) Reference115WriteResult {
	out := Reference115WriteResult{Name: a.Name, State: "unknown"}
	if ctx.Err() != nil {
		return out
	}
	p, e := peer.lookupAttempt(ctx, a)
	if e != nil || p.Attempt != a.ID || p.Folder != a.Folder || p.Entry.Name != a.Name || p.Entry.Kind != KindBinary ||
		p.Entry.Bytes != int64(a.Size) || !providerID.MatchString(p.Entry.ID) || !providerID.MatchString(p.Entry.Version) || ctx.Err() != nil {
		return out
	}
	d, e := peer.readPublished(ctx, p)
	defer clear(d.Data)
	sum := sha256.Sum256(d.Data)
	if e != nil || ctx.Err() != nil || d.Entry != p.Entry || len(d.Data) != a.Size ||
		d.SHA256 != a.Digest || hex.EncodeToString(sum[:]) != a.Digest {
		return out
	}
	out.State, out.SHA256 = "verified", a.Digest
	return out
}
