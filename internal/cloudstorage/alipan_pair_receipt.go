package cloudstorage

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"slices"
)

// ErrAlipanPairUnconfirmed is never authority to retry, release a reservation
// or change an original unknown outcome.
var ErrAlipanPairUnconfirmed = errors.New("original Alipan scheduled receipt could not be confirmed")

// AlipanPairProof lives only in the original process. It carries neither
// the reader nor the QR lease, upload ID, grant or raw owner/session.
type AlipanPairProof struct {
	done  <-chan struct{}
	chain []Entry
	seal  [32]byte
}

// Live is only an in-process UI hint. A positive result does not establish
// identity, validate the journal or authorize a read.
func (p AlipanPairProof) Live() bool {
	if p.done == nil || p.seal == ([32]byte{}) {
		return false
	}
	select {
	case <-p.done:
		return false
	default:
		return true
	}
}

func (c *BrowserConnection) alipanPairSeal(owner, revision string, chain []Entry, record alipanBoundReceipt) [32]byte {
	var empty [32]byte
	w := c.alipanWrite
	if owner == "" || len(revision) != 48 || !reference115CanonicalHex(revision) ||
		c.provider != alipanReferenceProvider || c.alipanQR == nil || w == nil || w.fingerprint == "" ||
		!record.valid() || record.Intent.Drive != w.drive {
		return empty
	}
	parent := w.folder
	if len(chain) > 0 {
		parent = chain[len(chain)-1].ID
	}
	if record.Intent.Parent != parent {
		return empty
	}
	buf, err := json.Marshal([]any{"happy:alipan:scheduled-proof:v1", owner, revision, c.alipanQR.client,
		w.fingerprint, w.drive, w.folder, chain, record})
	if err != nil {
		return empty
	}
	defer clear(buf)
	return sha256.Sum256(buf)
}

// RunPairWithProof replaces, never follows, RunPair for a single scheduled
// round. The caller owns the unique server-generated job revision. A failure
// to capture a binding never changes the original worker's error or rows.
func (s *AlipanPairSource) RunPairWithProof(ctx context.Context, in BaiduPairWork, revision string) (BaiduPairView, AlipanPairProof, error) {
	return s.runWithProof(ctx, in, revision, false)
}

// RunUploadWithProof is RunPairWithProof for the one-way scheduled upload task.
func (s *AlipanPairSource) RunUploadWithProof(ctx context.Context, in BaiduPairWork, revision string) (BaiduPairView, AlipanPairProof, error) {
	return s.runWithProof(ctx, in, revision, true)
}

func (s *AlipanPairSource) runWithProof(ctx context.Context, in BaiduPairWork, revision string, uploadOnly bool) (BaiduPairView, AlipanPairProof, error) {
	var empty AlipanPairProof
	if len(revision) != 48 || !reference115CanonicalHex(revision) {
		return BaiduPairView{}, empty, ErrScope
	}
	c := s.connection
	var record alipanBoundReceipt
	view, err := c.alipanPair(ctx, s.owner, s.folder, "", in, s, &record, uploadOnly)
	if !errors.Is(err, ErrAlipanPairUploadUnknown) || !view.Stopped || !record.valid() || !s.Active() {
		return view, empty, err
	}
	matched := false
	for _, row := range view.Steps {
		if row.State == "unknown" {
			if matched || row.Direction != "upload" || row.Name != record.Intent.Name {
				return view, empty, err
			}
			matched = true
		}
	}
	if !matched {
		return view, empty, err
	}
	seal := c.alipanPairSeal(s.owner, revision, s.chain, record)
	if seal == ([32]byte{}) {
		return view, empty, err
	}
	return view, AlipanPairProof{s.lease.ctx.Done(), slices.Clone(s.chain), seal}, err
}

// VerifyAlipanPairProof returns only a read-only observation, not permission
// to start. current must check original owner, terminal job pointer, drained
// worker, revision and exact unresolved row, without holding a lock over I/O.
func (c *BrowserConnection) VerifyAlipanPairProof(ctx context.Context, owner, revision, name string, proof AlipanPairProof, current func() bool) error {
	if current == nil || ctx.Err() != nil || proof.done == nil || proof.seal == ([32]byte{}) ||
		!reference115ValidName(name) || c.provider != alipanReferenceProvider || !c.alipanWriteCurrent() ||
		!current() || !c.archiveBusy.CompareAndSwap(false, true) {
		return ErrAlipanPairUnconfirmed
	}
	defer c.archiveBusy.Store(false)
	active := func() bool {
		c.mu.Lock()
		defer c.mu.Unlock()
		l := c.lease
		return l.owned(owner) && l.ctx.Done() == proof.done && l.ctx.Err() == nil && c.clock().Before(l.expires)
	}
	if !active() {
		return ErrAlipanPairUnconfirmed
	}
	err := c.run(ctx, owner, func(call context.Context, reader BinaryReader) error {
		read, ok := reader.(*alipanReadContract)
		w := c.alipanWrite
		if !ok || !read.ownedWrite || read.pinnedBody != nil || read.owner == "" ||
			read.drive != w.drive || read.folder != w.folder {
			return ErrAlipanPairUnconfirmed
		}
		scoped := *read
		scoped.folderRoot, scoped.folderChain = read.folder, proof.chain
		if len(proof.chain) != 0 {
			scoped.folder = proof.chain[len(proof.chain)-1].ID
		}
		find := func() (alipanBoundReceipt, bool) {
			if call.Err() != nil || !current() || !active() {
				return alipanBoundReceipt{}, false
			}
			record, e := w.journal.find(scoped.drive, scoped.folder, scoped.owner, name)
			return record, e == nil && c.alipanPairSeal(owner, revision, proof.chain, record) == proof.seal
		}
		before, ok := find()
		if !ok {
			return ErrAlipanPairUnconfirmed
		}
		got, e := scoped.download(call, before.Bound.File, &before.Intent)
		defer clear(got.Data)
		if e != nil || got.Entry.ID != before.Bound.File || got.Entry.Kind != KindBinary ||
			got.Entry.Name != before.Intent.Name || got.Entry.Bytes != int64(before.Intent.Size) ||
			len(got.Data) != before.Intent.Size || got.SHA256 != before.Intent.Digest {
			return ErrAlipanPairUnconfirmed
		}
		if after, ok := find(); !ok || after != before {
			return ErrAlipanPairUnconfirmed
		}
		return nil
	})
	if err != nil || ctx.Err() != nil || !current() || !active() || !c.alipanWriteCurrent() {
		return ErrAlipanPairUnconfirmed
	}
	return nil
}
