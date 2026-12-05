package cloudstorage

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
)

type quarkUploadIntent struct {
	Folder string `json:"folder"`
	Name   string `json:"name"`
	Size   int    `json:"size"`
	Digest string `json:"sha256"`
}

type quarkUploadStage string

const (
	quarkPreflight quarkUploadStage = "preflight"
	quarkHash      quarkUploadStage = "update-hash"
	quarkTransfer  quarkUploadStage = "transfer"
)

// This models an owned fixture, not a permission or atomic-create guarantee
// from Quark. Each issuing stage must atomically keep a competing name.
type quarkOwnedWritePeer interface {
	createOnly(context.Context, quarkUploadStage, quarkUploadIntent, string, []byte) (quarkUploadReply, error)
	readExact(context.Context, string, string) (quarkUploadReadback, error)
}

type quarkUploadReply struct {
	Folder, Name, State string
	Record, File        string // transfer record and resulting FID are not interchangeable
}

type quarkUploadReadback struct {
	Folder string
	Download
}

type quarkUploadBinding struct {
	Intent quarkUploadIntent `json:"intent"`
	File   string            `json:"fid"`
}

type quarkTerminalReceipt struct {
	Intent quarkUploadIntent `json:"intent"`
	State  string            `json:"state"`
	File   string            `json:"fid,omitempty"`
}

type quarkUploadJournal interface {
	finalize(quarkTerminalReceipt) error
	terminal(quarkUploadIntent) (quarkTerminalReceipt, error)
	vacant(quarkUploadIntent) bool
	reserve(quarkUploadIntent) error
	bind(quarkUploadBinding) error
	find(folder, name string) (quarkUploadBinding, error)
}

type QuarkOwnedUploadResult struct {
	State  string `json:"state"`
	Name   string `json:"name"`
	SHA256 string `json:"sha256,omitempty"`
}

func quarkUploadID(id string) bool { return quarkIdentifier(id) && id != "0" }
func (a quarkUploadIntent) valid() bool {
	return quarkUploadID(a.Folder) && reference115ValidName(a.Name) && a.Size > 0 && a.Size <= maxBinary &&
		len(a.Digest) == 64 && reference115CanonicalHex(a.Digest)
}
func (b quarkUploadBinding) valid() bool {
	return b.Intent.valid() && quarkUploadID(b.File) && b.File != b.Intent.Folder
}

func quarkUploadMatches(data []byte, a quarkUploadIntent) bool {
	if len(data) != a.Size || !a.valid() {
		return false
	}
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:]) == a.Digest
}

func runQuarkOwnedUpload(ctx context.Context, a quarkUploadIntent, prior []Entry, data []byte, j quarkUploadJournal, peer quarkOwnedWritePeer) QuarkOwnedUploadResult {
	out := QuarkOwnedUploadResult{State: "not-started", Name: a.Name}
	if ctx == nil || ctx.Err() != nil || peer == nil || j == nil || !quarkUploadMatches(data, a) {
		return out
	}
	out.State = "unknown"
	if !j.vacant(a) {
		return out
	}
	// A present name never authorizes a mutation. A missing name in a listing
	// proves nothing about concurrent writes or a prior lost response.
	for _, row := range prior {
		if baiduCompareKey(row.Name) == baiduCompareKey(a.Name) {
			out.State = "kept"
			return out
		}
	}
	if j.reserve(a) != nil {
		return out
	}
	record := ""
	for _, stage := range []quarkUploadStage{quarkPreflight, quarkHash, quarkTransfer} {
		if ctx.Err() != nil {
			return out
		}
		var body []byte
		if stage == quarkTransfer {
			body = data
		}
		reply, err := peer.createOnly(ctx, stage, a, record, body)
		if err != nil || ctx.Err() != nil || reply.Folder != a.Folder || reply.Name != a.Name {
			return out
		}
		switch reply.State {
		case "kept":
			if reply.File != "" || reply.Record != "" {
				return out
			}
			if j.finalize(quarkTerminalReceipt{Intent: a, State: "kept"}) != nil {
				return out
			}
			out.State = "kept"
			return out
		case "created-fid":
			b := quarkUploadBinding{a, reply.File}
			if !b.valid() || reply.Record != "" || b.File == record {
				return out
			}
			for _, row := range prior {
				if row.ID == b.File {
					return out
				}
			}
			if j.bind(b) != nil {
				return out
			}
			checked := checkQuarkOwnedUpload(ctx, b, peer)
			if checked.State == "verified" && j.finalize(quarkTerminalReceipt{a, "verified", b.File}) != nil {
				return out
			}
			return checked
		case "continue":
			if stage == quarkTransfer || reply.File != "" || !quarkUploadID(reply.Record) || reply.Record == a.Folder ||
				(record != "" && record != reply.Record) {
				return out
			}
			record = reply.Record
		default:
			return out
		}
	}
	return out
}

func checkQuarkOwnedUpload(ctx context.Context, binding quarkUploadBinding, peer quarkOwnedWritePeer) QuarkOwnedUploadResult {
	a := binding.Intent
	out := QuarkOwnedUploadResult{State: "unknown", Name: a.Name}
	if ctx == nil || ctx.Err() != nil || !binding.valid() || peer == nil {
		return out
	}
	d, err := peer.readExact(ctx, a.Folder, binding.File)
	defer clear(d.Data)
	if err != nil || ctx.Err() != nil || d.Folder != a.Folder || d.Entry.ID != binding.File ||
		d.Entry.Name != a.Name || d.Entry.Kind != KindBinary || d.Entry.Bytes != int64(a.Size) ||
		d.SHA256 != a.Digest || !quarkUploadMatches(d.Data, a) {
		return out
	}
	out.State, out.SHA256 = "verified", a.Digest
	return out
}
