//go:build happy_m25_native_proof

package filebrowser

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"time"
)

type nativePlacementFrame struct {
	nonemptyFolderFrame
	Evidence           *nativePlacementLedger `json:"placementEvidence,omitempty"`
	CreationCheckpoint json.RawMessage        `json:"creationCheckpoint,omitempty"`
}
type nativePlacementApproval struct {
	Binding     initialFolderBinding
	Parent      string
	Revision    uint64
	Outer       [32]byte
	Current     NativeV3FixtureState
	Publication Plan
	Ack         bool
}
type nativePlacementLedger struct {
	Approval                       nativePlacementApproval
	ReviewDigest                   [32]byte
	Blob                           BlobID
	ReceiptAt                      time.Time
	PendingID, TerminalID, Outcome string
}

func (f NativeV3FixtureFormat) ledgerMatches(a nativePlacementApproval, digest [32]byte) bool {
	raw, e := json.Marshal(a)
	parent, rev := f.NativeProofPlacementTarget()
	return e == nil && sha256.Sum256(raw) == digest && a.Binding == f.binding && a.Parent == parent && a.Revision == rev && a.Ack &&
		a.Outer != ([32]byte{}) && a.Current.StageState == "ready" && a.Current.Pending == 0 && a.Current.Files == 0 && a.Current.CatalogVersion == 0 &&
		a.Publication.Operation == "publish" && a.Publication.StageID != nil && a.Publication.StoreID == f.binding.StoreID &&
		a.Publication.Version == a.Current.CatalogVersion
}
func (f NativeV3FixtureFormat) validPlacement(d diskImage, z nativePlacementLedger) bool {
	a := z.Approval
	if !f.ledgerMatches(a, z.ReviewDigest) || !validID(string(z.Blob), "b-") || !validID(z.PendingID, "r-") ||
		z.ReceiptAt.IsZero() || !z.ReceiptAt.Before(a.Publication.ExpiresAt) {
		return false
	}
	same := func(r diskReceipt) bool {
		return r.Owner == a.Binding.OwnerID && r.Epoch == a.Binding.OwnerEpoch && r.Receipt.ID == z.PendingID &&
			r.Receipt.PlanID == a.Publication.ID && r.Receipt.PlanDigest == a.Publication.Digest && r.Receipt.StageID != nil && *r.Receipt.StageID == *a.Publication.StageID &&
			r.Receipt.After == a.Publication.After && r.Receipt.RecordedAt.Equal(z.ReceiptAt)
	}
	if z.Outcome == "unknown" {
		return z.TerminalID == "" && d.Generation == a.Current.Generation+1 && d.CatalogVersion == a.Current.CatalogVersion &&
			len(d.Intents) == 1 && len(d.Records) == 0 && same(d.Intents[0].Evidence) && d.Intents[0].Blob == z.Blob
	}
	return z.Outcome == "committed" && z.TerminalID == z.PendingID && d.Generation >= a.Current.Generation+2 && d.CatalogVersion == a.Current.CatalogVersion+1 &&
		len(d.Intents) == 0 && len(d.Records) == 1 && len(d.Receipts) == 1 && same(d.Receipts[0]) && d.Receipts[0].Receipt.Status == "committed" && d.Records[0].Blob == z.Blob
}
func (f NativeV3FixtureFormat) encodePlacement(d diskImage, x privateIndexExtension, strict bool) ([]byte, error) {
	var z nativePlacementLedger
	if json.Unmarshal(x.payload, &z) != nil || x.unresolved != (z.Outcome == "unknown") ||
		strict && (!f.valid(d) || !f.validPlacement(d, z)) {
		return nil, invalid()
	}
	return json.Marshal(f.placementFrame(d, &z))
}
func (f NativeV3FixtureFormat) ExecuteNativePlacementLedger(s *Store, a Access, id, key string, approved []byte, digest [32]byte) (Receipt, error) {
	var review nativePlacementApproval
	if json.Unmarshal(approved, &review) != nil || !f.ledgerMatches(review, digest) || a.OwnerID() != f.binding.OwnerID ||
		a.IdentityEpoch() != f.binding.OwnerEpoch || review.Publication.ID != id {
		return Receipt{}, invalid()
	}
	canonical, e := json.Marshal(review)
	if e != nil || !bytes.Equal(approved, canonical) {
		return Receipt{}, invalid()
	}
	claim := exactPublicationMedia{identity: ImageIdentity{true, review.Outer}, generation: review.Current.Generation, catalog: review.Current.CatalogVersion}
	claim.placement = func(p Plan, blob BlobID, unknown, terminal diskReceipt) (privateIndexExtension, privateIndexExtension, error) {
		raw, e := json.Marshal(p)
		known, ke := json.Marshal(review.Publication)
		if e != nil || ke != nil || !bytes.Equal(raw, known) || unknown.Receipt.ID != terminal.Receipt.ID {
			return privateIndexExtension{}, privateIndexExtension{}, invalid()
		}
		before := nativePlacementLedger{review, digest, blob, unknown.Receipt.RecordedAt, unknown.Receipt.ID, "", "unknown"}
		after := before
		after.TerminalID, after.Outcome = terminal.Receipt.ID, "committed"
		pending, e := json.Marshal(before)
		resolved, re := json.Marshal(after)
		if e != nil || re != nil {
			return privateIndexExtension{}, privateIndexExtension{}, invalid()
		}
		return privateIndexExtension{pending, true}, privateIndexExtension{resolved, false}, nil
	}
	return s.executeAtMedia(a, id, key, &claim)
}
func (f NativeV3FixtureFormat) InspectNativePlacementLedger(ctx context.Context, media ReadStorage) ([]byte, Receipt, error) {
	v, e := inspectWithFormat(ctx, media, f.binding.StoreID, false, f.privateProofFormat())
	if e != nil || v.result.Unresolved > 0 || v.validated.extension.unresolved || len(v.validated.extension.payload) == 0 ||
		len(v.validated.image.Receipts) != 1 {
		return nil, Receipt{}, invalid()
	}
	return bytes.Clone(v.validated.extension.payload), copyReceipt(v.validated.image.Receipts[0].Receipt), nil
}
