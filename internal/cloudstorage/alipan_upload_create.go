package cloudstorage

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"slices"
)

const alipanOwnedPartBytes = 4 << 20

// These types mirror the official Personal SDK fields needed by the owned
// reference. Classification below is intentionally stricter than the SDK's
// optional response model. It is not proof of production field combinations.
type alipanUploadIntent struct {
	Drive  string
	Parent string
	Name   string
	Size   int
	Digest string
}
type alipanCreatePart struct {
	Number int    `json:"part_number"`
	URL    string `json:"upload_url"`
}
type alipanCreateFileReply struct {
	Drive    string             `json:"drive_id"`
	Parent   string             `json:"parent_file_id"`
	Name     string             `json:"file_name"`
	File     string             `json:"file_id"`
	Existing *bool              `json:"exist"`
	Rapid    *bool              `json:"rapid_upload"`
	Upload   string             `json:"upload_id"`
	Parts    []alipanCreatePart `json:"part_info_list"`
}
type alipanUploadBinding struct {
	Drive  string `json:"drive_id"`
	File   string `json:"file_id"`
	Upload string `json:"upload_id"`
}
type AlipanUploadReceipt struct {
	State    string `json:"state"`
	Name     string `json:"name"`
	SHA256   string `json:"sha256,omitempty"`
	conflict string
}
type alipanPartReceipt struct {
	Number int    `json:"part_number"`
	Size   int64  `json:"part_size"`
	ETag   string `json:"etag"`
}

type alipanWritePeer interface {
	createAbsent(context.Context, alipanUploadIntent, int) (alipanCreateFileReply, error)
	putPart(context.Context, alipanUploadBinding, alipanCreatePart, []byte) (alipanPartReceipt, error)
	verifyParts(context.Context, alipanUploadBinding, []alipanPartReceipt) error
	complete(context.Context, alipanUploadBinding) error
	readback(context.Context, string) (Download, error)
}

func (a alipanUploadIntent) valid() bool {
	return providerID.MatchString(a.Drive) && providerID.MatchString(a.Parent) && a.Parent != "root" &&
		reference115ValidName(a.Name) && a.Size >= 1 && a.Size <= maxBinary && len(a.Digest) == 64 && reference115CanonicalHex(a.Digest)
}
func alipanTrue(v *bool) bool { return v != nil && *v }
func alipanReplyStage(want alipanUploadIntent, reply alipanCreateFileReply, prior []Entry, count int) string {
	if !want.valid() || reply.Drive != want.Drive || reply.Parent != want.Parent || reply.Name != want.Name ||
		!providerID.MatchString(reply.File) || reply.File == "root" || reply.File == want.Parent || count < 1 || count > maxBinary/alipanOwnedPartBytes {
		return "unknown"
	}
	if alipanTrue(reply.Existing) {
		if alipanTrue(reply.Rapid) || reply.Upload != "" || len(reply.Parts) != 0 {
			return "unknown"
		}
		return "kept"
	}
	for _, f := range prior {
		if f.ID == reply.File {
			return "unknown"
		}
	}
	if alipanTrue(reply.Rapid) {
		if reply.Upload != "" || len(reply.Parts) != 0 {
			return "unknown"
		}
		return "readback"
	}
	if !providerID.MatchString(reply.Upload) || len(reply.Parts) != count {
		return "unknown"
	}
	seen := make([]bool, count)
	for _, p := range reply.Parts {
		if p.Number < 1 || p.Number > count || seen[p.Number-1] || len(p.URL) < 1 || len(p.URL) > 8192 {
			return "unknown"
		}
		seen[p.Number-1] = true
	}
	return "parts"
}

// Only verified new bytes or a proven atomic no-create are terminal known
// outcomes. In particular CompleteUpload loss does not authorize a new create.
func runAlipanOwnedCreate(ctx context.Context, a alipanUploadIntent, prior []Entry, data []byte, reserve func(alipanUploadIntent) error, peer alipanWritePeer, remember func(alipanUploadIntent, alipanUploadBinding) error) AlipanUploadReceipt {
	out := AlipanUploadReceipt{State: "not-started", Name: a.Name}
	if !a.valid() || reserve == nil || peer == nil || ctx.Err() != nil || len(data) != a.Size {
		return out
	}
	sum := sha256.Sum256(data)
	if hex.EncodeToString(sum[:]) != a.Digest {
		return out
	}
	for _, f := range prior {
		if baiduCompareKey(f.Name) == baiduCompareKey(a.Name) {
			out.State = "kept"
			return out
		}
	}
	out.State = "unknown"
	if reserve(a) != nil || ctx.Err() != nil {
		return out
	}
	partCount := (len(data) + alipanOwnedPartBytes - 1) / alipanOwnedPartBytes
	reply, e := peer.createAbsent(ctx, a, partCount)
	if e != nil || ctx.Err() != nil {
		return out
	}
	stage := alipanReplyStage(a, reply, prior, partCount)
	tuple := alipanUploadBinding{reply.Drive, reply.File, reply.Upload}
	if (stage == "parts" || stage == "readback") && (remember == nil || remember(a, tuple) != nil || ctx.Err() != nil) {
		return out
	}
	switch stage {
	case "kept":
		out.State, out.conflict = "kept", reply.File
		return out
	case "parts":
		parts := slices.Clone(reply.Parts)
		slices.SortFunc(parts, func(a, b alipanCreatePart) int { return a.Number - b.Number })
		got := make([]alipanPartReceipt, 0, len(parts))
		for _, p := range parts {
			offset := (p.Number - 1) * alipanOwnedPartBytes
			chunk := data[offset:min(offset+alipanOwnedPartBytes, len(data))]
			if ctx.Err() != nil {
				return out
			}
			ack, err := peer.putPart(ctx, tuple, p, chunk)
			if err != nil || ack.Number != p.Number || ack.Size != int64(len(chunk)) || !alipanETag(ack.ETag) {
				return out
			}
			got = append(got, ack)
		}
		// A successful PUT and an opaque ETag are insufficient to complete an
		// upload. The same session must report one exact receipt for each part.
		if ctx.Err() != nil || peer.verifyParts(ctx, tuple, got) != nil || ctx.Err() != nil || peer.complete(ctx, tuple) != nil {
			return out
		}
	case "readback":
		// Fast-path never touches part or complete routes.
	default:
		return out
	}
	if ctx.Err() != nil {
		return out
	}
	d, e := peer.readback(ctx, reply.File)
	defer clear(d.Data)
	got := sha256.Sum256(d.Data)
	if e != nil || ctx.Err() != nil || d.Entry.ID != reply.File || d.Entry.Name != a.Name || d.Entry.Kind != KindBinary || d.Entry.Bytes != int64(a.Size) ||
		len(d.Data) != a.Size || d.SHA256 != a.Digest || hex.EncodeToString(got[:]) != a.Digest {
		return out
	}
	out.State, out.SHA256 = "verified", a.Digest
	return out
}

// Finish just the private receipt. Its caller has already rechecked the live
// owned authorization. No further provider request or reservation is made.
func settleAlipanUpload(j alipanOwnedJournal, out AlipanUploadReceipt, a alipanUploadIntent, owner string, bound alipanUploadBinding) error {
	rec := alipanSettledReceipt{Intent: a, Account: owner}
	switch {
	case out.State == "verified" && out.SHA256 == a.Digest:
		rec.Bound = bound
	case out.State == "kept" && out.conflict != "":
		rec.Existing = out.conflict
	default:
		return nil
	}
	if out.Name != a.Name || !rec.valid() {
		return ErrScope
	}
	return j.settle(rec)
}
