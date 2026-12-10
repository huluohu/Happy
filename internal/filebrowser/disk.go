package filebrowser

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"io"
	"reflect"
	"sort"
	"unicode/utf8"

	"happy.local/happy/internal/jsonbound"
)

// These are the sole private persistence records. Public DTOs carry no custody,
// owner, epoch, session binding or retained execute-key material.
type diskRecord struct {
	Owner string `json:"ownerId"`
	Epoch string `json:"ownerEpoch"`
	Blob  BlobID `json:"blobId"`
	Item  Item   `json:"item"`
}
type diskStage struct {
	Owner       string `json:"ownerId"`
	Epoch       string `json:"ownerEpoch"`
	Blob        BlobID `json:"blobId"`
	SessionHash string `json:"sessionHash"`
	Stage       Stage  `json:"stage"`
}
type diskReceipt struct {
	Owner   string  `json:"ownerId"`
	Epoch   string  `json:"ownerEpoch"`
	KeyHash string  `json:"keyHash"`
	Receipt Receipt `json:"receipt"`
}
type diskIntent struct {
	Evidence  diskReceipt `json:"evidence"`
	Blob      BlobID      `json:"blobId"`
	Successor uint64      `json:"successor"`
}
type diskImage struct {
	Schema         int           `json:"schema"`
	StoreID        string        `json:"storeId"`
	Generation     uint64        `json:"generation"`
	CatalogVersion uint64        `json:"catalogVersion"`
	Records        []diskRecord  `json:"records"`
	Stages         []diskStage   `json:"stages"`
	Intents        []diskIntent  `json:"intents"`
	Receipts       []diskReceipt `json:"receipts"`
}

// ValidatedImage is opaque and detached from its input. Its private slices are
// never returned to consumers or mutated after validation.
type ValidatedImage struct {
	image     diskImage
	raw       []byte
	extension privateIndexExtension
}

func InitialImage(storeID string) ([]byte, error) {
	if !validID(storeID, "fs-") {
		return nil, invalid()
	}
	return json.Marshal(diskImage{1, storeID, 1, 0, []diskRecord{}, []diskStage{}, []diskIntent{}, []diskReceipt{}})
}
func ValidateImage(raw []byte, storeID string) (ValidatedImage, error) {
	var d diskImage
	if len(raw) == 0 || len(raw) > MaxIndexBytes || !utf8.Valid(raw) || !jsonbound.ValidUnicodeEscapes(raw) {
		return ValidatedImage{}, invalid()
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	node, e := readNode(dec, 0)
	if e != nil {
		return ValidatedImage{}, invalid()
	}
	if _, e = dec.Token(); e != io.EOF || !matches(node, reflect.TypeOf(d)) {
		return ValidatedImage{}, invalid()
	}
	if json.Unmarshal(raw, &d) != nil || validateDisk(d, storeID) != nil {
		return ValidatedImage{}, invalid()
	}
	return ValidatedImage{image: d, raw: append([]byte(nil), raw...)}, nil
}
func scope(owner, epoch string) string { return owner + "\x00" + epoch }

// validIdentityReference matches the existing enrolled account ID and book epoch
// grammar in internal/identity/book.go; display names never confer ownership.
func validIdentityReference(s string) bool { return lowerHex(s, 64) }

func validateDisk(d diskImage, storeID string) error {
	return validateDiskWithStageLimit(d, storeID, MaxFileBytes)
}

func validateDiskWithStageLimit(d diskImage, storeID string, stageLimit int64) error {
	if d.Schema != 1 && d.Schema != 2 || d.StoreID != storeID || !validID(storeID, "fs-") || d.Generation < 1 || d.Generation > MaxSafeInteger || d.CatalogVersion > MaxSafeInteger || d.Generation <= d.CatalogVersion || d.Records == nil || d.Stages == nil || d.Intents == nil || d.Receipts == nil || len(d.Records)+len(d.Stages) > MaxFilesTotal || len(d.Stages) > MaxStages || len(d.Intents) > 1 || len(d.Receipts)+len(d.Intents) > MaxReceiptsTotal {
		return invalid()
	}
	renameEvidence := false
	for _, r := range d.Receipts {
		renameEvidence = renameEvidence || r.Receipt.Operation == "rename"
	}
	for _, in := range d.Intents {
		renameEvidence = renameEvidence || in.Evidence.Receipt.Operation == "rename"
	}
	if (d.Schema == 2) != renameEvidence {
		return invalid()
	}
	ids, blobs, names, sessions := map[string]bool{}, map[BlobID]bool{}, map[string]bool{}, map[string]bool{}
	counts, history := map[string]int{}, map[string]int{}
	var payload int64
	add := func(owner, epoch, id, name string, blob BlobID, size int64) bool {
		sc := scope(owner, epoch)
		name = sc + "\x00" + NameKey(name)
		if !validIdentityReference(owner) || !validIdentityReference(epoch) || !validID(string(blob), "b-") || ids[id] || blobs[blob] || names[name] {
			return false
		}
		ids[id] = true
		blobs[blob] = true
		names[name] = true
		counts[sc]++
		payload += size
		return counts[sc] <= MaxFilesPerOwner && payload <= MaxPayloadBytes
	}
	for _, r := range d.Records {
		if !validItem(r.Item) || !add(r.Owner, r.Epoch, r.Item.ID, r.Item.Name, r.Blob, r.Item.Bytes) {
			return invalid()
		}
	}
	for _, st := range d.Stages {
		if !validSizedStage(st.Stage, stageLimit) || st.Stage.ExpiresAt.IsZero() || !lowerHex(st.SessionHash, 64) || sessions[st.SessionHash] || !add(st.Owner, st.Epoch, st.Stage.ID, st.Stage.Name, st.Blob, st.Stage.Bytes) {
			return invalid()
		}
		sessions[st.SessionHash] = true
	}
	plans, keys := map[string]bool{}, map[string]bool{}
	checkReceipt := func(r diskReceipt, intent bool) bool {
		sc := scope(r.Owner, r.Epoch)
		key := sc + "\x00" + r.KeyHash
		if !validIdentityReference(r.Owner) || !validIdentityReference(r.Epoch) || !lowerHex(r.KeyHash, 64) || !validReceipt(r.Receipt) || r.Receipt.StoreID != storeID || r.Receipt.RecordedAt.IsZero() || r.Receipt.BaseVersion > d.CatalogVersion || ids[r.Receipt.ID] || plans[r.Receipt.PlanID] || keys[key] || (r.Receipt.Status == "unknown") != intent {
			return false
		}
		if r.Receipt.Status == "committed" && *r.Receipt.ResultVersion > d.CatalogVersion {
			return false
		}
		ids[r.Receipt.ID] = true
		plans[r.Receipt.PlanID] = true
		keys[key] = true
		history[sc]++
		return history[sc] <= MaxReceiptsPerOwner
	}
	for _, r := range d.Receipts {
		if !checkReceipt(r, false) {
			return invalid()
		}
	}
	// Receipt history is complete: reconstruct all committed revisions rather than
	// accepting a well-formed but contradictory catalog or invented version.
	commits := []diskReceipt{}
	for _, r := range d.Receipts {
		if r.Receipt.Status == "committed" {
			commits = append(commits, r)
		}
	}
	sort.Slice(commits, func(i, j int) bool { return *commits[i].Receipt.ResultVersion < *commits[j].Receipt.ResultVersion })
	if uint64(len(commits)) != d.CatalogVersion {
		return invalid()
	}
	reconstructed := map[string]diskRecord{}
	historicalNames := map[string]string{}
	historical := map[uint64][]diskReceipt{}
	for _, r := range d.Receipts {
		if r.Receipt.Status == "not_applied" && r.Receipt.Operation != "publish" {
			historical[r.Receipt.BaseVersion] = append(historical[r.Receipt.BaseVersion], r)
		}
	}
	checkHistorical := func(version uint64) bool {
		for _, r := range historical[version] {
			old, exists := reconstructed[r.Receipt.FileID]
			if !exists || old.Owner != r.Owner || old.Epoch != r.Epoch || old.Item != *r.Receipt.Before {
				return false
			}
		}
		return true
	}
	if !checkHistorical(0) {
		return invalid()
	}
	for i, r := range commits {
		p := r.Receipt
		if *p.ResultVersion != uint64(i+1) {
			return invalid()
		}
		old, exists := reconstructed[p.FileID]
		if p.Operation == "publish" {
			if exists {
				return invalid()
			}
		} else if !exists || old.Owner != r.Owner || old.Epoch != r.Epoch || old.Item != *p.Before {
			return invalid()
		}
		name := scope(r.Owner, r.Epoch) + "\x00" + NameKey(p.After.Name)
		if fileID, occupied := historicalNames[name]; occupied && fileID != p.FileID {
			return invalid()
		}
		if exists {
			delete(historicalNames, scope(old.Owner, old.Epoch)+"\x00"+NameKey(old.Item.Name))
		}
		historicalNames[name] = p.FileID
		reconstructed[p.FileID] = diskRecord{Owner: r.Owner, Epoch: r.Epoch, Item: p.After}
		if !checkHistorical(uint64(i + 1)) {
			return invalid()
		}
	}
	if len(reconstructed) != len(d.Records) {
		return invalid()
	}
	for _, r := range d.Records {
		old, ok := reconstructed[r.Item.ID]
		if !ok || old.Item != r.Item || old.Owner != r.Owner || old.Epoch != r.Epoch {
			return invalid()
		}
	}
	for _, in := range d.Intents {
		r := in.Evidence
		p := r.Receipt
		if !checkReceipt(r, true) || p.BaseVersion != d.CatalogVersion || d.CatalogVersion == MaxSafeInteger || in.Successor != d.CatalogVersion+1 || !validID(string(in.Blob), "b-") {
			return invalid()
		}
		found := false
		if p.Operation == "publish" {
			for _, st := range d.Stages {
				if st.Stage.ID == *p.StageID && st.Blob == in.Blob && st.Owner == r.Owner && st.Epoch == r.Epoch && st.Stage.Status == "ready" && st.Stage.Name == p.After.Name && st.Stage.Bytes == p.After.Bytes && *st.Stage.SHA256 == p.After.SHA256 {
					found = true
				}
			}
		} else {
			for _, v := range d.Records {
				if v.Item == *p.Before && v.Owner == r.Owner && v.Epoch == r.Epoch && v.Blob == in.Blob {
					found = true
				}
			}
		}
		if !found {
			return invalid()
		}
		if p.Operation == "rename" && !nameAvailable(&d, r.Owner, r.Epoch, p.FileID, p.After.Name) {
			return invalid()
		}
	}
	return nil
}
func cloneDisk(d diskImage) diskImage {
	raw, _ := json.Marshal(d)
	var out diskImage
	_ = json.Unmarshal(raw, &out)
	return out
}
func encodeDisk(d diskImage) ([]byte, error) {
	if e := validateDisk(d, d.StoreID); e != nil {
		return nil, e
	}
	raw, e := json.Marshal(d)
	if len(raw) > MaxIndexBytes {
		return nil, invalid()
	}
	return raw, e
}
func imageFor(raw []byte) Image { return Image{ImageIdentity{true, sha256.Sum256(raw)}, raw} }
