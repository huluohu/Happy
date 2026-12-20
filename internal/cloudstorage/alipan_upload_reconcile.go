package cloudstorage

import (
	"context"
	"crypto/sha256"
	"fmt"
	"net/http"
)

type alipanReceiptLookup interface {
	find(string, string, string, string) (alipanBoundReceipt, error)
}

type alipanOwnedJournal interface {
	alipanReceiptLookup
	current() bool
	unreserved(drive, parent, name string) bool
	reserve(alipanUploadIntent) error
	bind(alipanUploadIntent, string, alipanUploadBinding) error
	settled(drive, parent, owner, name string) (alipanSettledReceipt, bool, error)
	settle(alipanSettledReceipt) error
}

type alipanBoundReceipt struct {
	Intent  alipanUploadIntent  `json:"intent"`
	Account string              `json:"account"`
	Bound   alipanUploadBinding `json:"bound"`
}

func (r alipanBoundReceipt) valid() bool {
	return r.Intent.valid() && providerID.MatchString(r.Account) && r.Bound.Drive == r.Intent.Drive && r.Bound.File != "root" &&
		r.Bound.File != r.Intent.Parent && providerID.MatchString(r.Bound.File) && (r.Bound.Upload == "" || providerID.MatchString(r.Bound.Upload))
}

// An exact, append-only conclusion of an original attempt. A definite
// no-create conflict is not a successful upload and has no bound receipt.
type alipanSettledReceipt struct {
	Intent   alipanUploadIntent  `json:"intent"`
	Account  string              `json:"account"`
	Bound    alipanUploadBinding `json:"bound"`
	Existing string              `json:"existing,omitempty"`
}

func (r alipanSettledReceipt) valid() bool {
	if r.Existing != "" {
		return r.Intent.valid() && providerID.MatchString(r.Account) && providerID.MatchString(r.Existing) &&
			r.Existing != "root" && r.Existing != r.Intent.Parent && r.Bound == (alipanUploadBinding{})
	}
	return (alipanBoundReceipt{r.Intent, r.Account, r.Bound}).valid()
}

type alipanRecoveryConfig struct {
	drive   string
	journal alipanReceiptLookup
}

// NewAlipanOwnedQRRecoveryReference is the read-only profile for a restored
// independent copy. A backup, even with a matching marker, cannot prove it
// contains every write reservation. Never configure an upload peer here.
// Missing or invalid journals leave results unknown rather than enabling writes.
func NewAlipanOwnedQRRecoveryReference(api, media, callback, qr, client, drive, folder, journalDir, journalIdentity string, tr http.RoundTripper) (*BrowserConnection, error) {
	c, err := NewAlipanQRBrowserReference(api, media, callback, qr, client, drive, folder, tr)
	if err != nil {
		return nil, err
	}
	recovery := &alipanRecoveryConfig{drive: drive}
	if journal, err := openAlipanOwnedJournal(journalDir, journalIdentity, client); err == nil {
		recovery.journal = journal
	}
	c.alipanRecovery = recovery
	return c, nil
}

// NewAlipanOwnedNativeRecoveryProfile opens only the original retained
// journal. The native read profile pins its account before QR approval and
// cannot issue an upload grant. An independent copy is not the original.
func NewAlipanOwnedNativeRecoveryProfile(api, media, origin, qr, client, account, drive, folder, dir, identity, fingerprint string, tr http.RoundTripper) (*BrowserConnection, error) {
	c, err := NewAlipanOwnedReadProfile(api, media, origin, qr, client, account, drive, folder, tr)
	if err != nil {
		return nil, err
	}
	journal, err := openAlipanOwnedJournal(dir, identity, client, fingerprint)
	if err != nil {
		return nil, err
	}
	c.alipanRecovery = &alipanRecoveryConfig{drive: drive, journal: journal}
	return c, nil
}

// CheckAlipanUpload never issues a create, put, completion, or listing. An
// unknown receipt without a bound provider file ID cannot be guessed by name.
func (c *BrowserConnection) CheckAlipanUpload(ctx context.Context, owner, name string) (out AlipanUploadReceipt, err error) {
	return c.CheckAlipanSelectedUpload(ctx, owner, "", name)
}

func (c *BrowserConnection) CheckAlipanSelectedUpload(ctx context.Context, owner, selection, name string) (out AlipanUploadReceipt, err error) {
	var journal alipanReceiptLookup
	var drive string
	if w := c.alipanWrite; w != nil {
		if !w.journal.current() {
			return out, ErrScope
		}
		journal, drive = w.journal, w.drive
	} else if rec := c.alipanRecovery; rec != nil {
		journal, drive = rec.journal, rec.drive
	}
	if drive == "" || !reference115ValidName(name) {
		return out, ErrScope
	}
	out = AlipanUploadReceipt{State: "unknown", Name: name}
	err = c.alipanView(ctx, owner, selection, func(call context.Context, _ *browserLease, p *alipanReadContract, target alipanFolderTarget) error {
		if target.file.ID != "" || (selection != "" && !target.folderSelection) || p.owner == "" || p.drive != drive {
			return ErrScope
		}
		if journal == nil {
			return nil
		}
		rec, e := journal.find(p.drive, p.folder, p.owner, name)
		if e != nil || call.Err() != nil {
			return nil
		}
		got, e := p.download(call, rec.Bound.File, &rec.Intent)
		defer clear(got.Data)
		if e != nil || call.Err() != nil || got.Entry.Kind != KindBinary || got.Entry.Name != rec.Intent.Name ||
			got.Entry.ID != rec.Bound.File || got.Entry.Bytes != int64(rec.Intent.Size) || len(got.Data) != rec.Intent.Size ||
			got.SHA256 != rec.Intent.Digest || fmt.Sprintf("%x", sha256.Sum256(got.Data)) != rec.Intent.Digest {
			return nil
		}
		if c.alipanRecovery != nil {
			// A move or replacement during the read invalidates this
			// observation. Do not clear a reservation or change job state.
			after, err := journal.find(p.drive, p.folder, p.owner, name)
			if err != nil || after != rec || call.Err() != nil {
				return nil
			}
		}
		out.Name, out.State, out.SHA256 = rec.Intent.Name, "verified", rec.Intent.Digest
		return nil
	})
	if err != nil {
		return AlipanUploadReceipt{}, err
	}
	return
}
