package cloudstorage

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
	"testing"
)

type alipanWriteCase struct {
	reply                                            alipanCreateFileReply
	actual                                           Download
	createCount, partCount, completeCount, readCount int
	verifyCount                                      int
	invalidPartReceipt                               bool
	lost                                             bool
	tuple                                            alipanUploadBinding
}

func (p *alipanWriteCase) createAbsent(context.Context, alipanUploadIntent, int) (alipanCreateFileReply, error) {
	p.createCount++
	return p.reply, nil
}
func (p *alipanWriteCase) putPart(_ context.Context, k alipanUploadBinding, part alipanCreatePart, b []byte) (alipanPartReceipt, error) {
	if p.tuple != k || part.Number != p.partCount+1 || len(b) == 0 {
		return alipanPartReceipt{}, ErrScope
	}
	p.partCount++
	return alipanPartReceipt{part.Number, int64(len(b)), `"test-tag"`}, nil
}
func (p *alipanWriteCase) verifyParts(_ context.Context, k alipanUploadBinding, got []alipanPartReceipt) error {
	p.verifyCount++
	if p.tuple != k || p.invalidPartReceipt || len(got) != p.partCount {
		return ErrIncomplete
	}
	return nil
}
func (p *alipanWriteCase) complete(_ context.Context, k alipanUploadBinding) error {
	p.completeCount++
	if p.lost || p.tuple != k {
		return errors.New("completion outcome is unknown")
	}
	return nil
}
func (p *alipanWriteCase) readback(context.Context, string) (Download, error) {
	p.readCount++
	f := p.actual
	f.Data = append([]byte(nil), f.Data...)
	return f, nil
}
func TestAlipanOwnedCreateDistinguishesConflictRapidAndUploadTuple(t *testing.T) {
	data := []byte(strings.Repeat("a", alipanOwnedPartBytes) + "last-part")
	sum := sha256.Sum256(data)
	yes := true
	body := alipanUploadIntent{"Drive", "Approved", "Expected.txt", len(data), hex.EncodeToString(sum[:])}
	base := alipanCreateFileReply{Drive: body.Drive, Parent: body.Parent, Name: body.Name, File: "NewFile"}
	read := Download{Entry: Entry{ID: "NewFile", Name: body.Name, Bytes: int64(body.Size), Kind: KindBinary}, Data: data, SHA256: body.Digest}
	old := base
	old.Existing = &yes
	rapid := base
	rapid.Rapid = &yes
	unidentified := rapid
	unidentified.File = ""
	conflicting := rapid
	conflicting.Existing = &yes
	normal := base
	normal.Upload = "OwnedSession"
	normal.Parts = []alipanCreatePart{{2, "https://owned/2"}, {1, "https://owned/1"}}
	for _, tc := range []struct {
		name                             string
		reply                            alipanCreateFileReply
		prior                            []Entry
		read                             Download
		lost                             bool
		state                            string
		create, parts, finish, downloads int
	}{
		{"conflict", old, nil, read, false, "kept", 1, 0, 0, 0},
		{"known namesake", base, []Entry{{ID: "Old", Name: body.Name}}, read, false, "kept", 0, 0, 0, 0},
		{"rapid exact", rapid, nil, read, false, "verified", 1, 0, 0, 1},
		{"rapid unverified identity", unidentified, nil, read, false, "unknown", 1, 0, 0, 0},
		{"rapid not new ID", rapid, []Entry{{ID: "NewFile", Name: "other"}}, read, false, "unknown", 1, 0, 0, 0},
		{"contradictory", conflicting, nil, read, false, "unknown", 1, 0, 0, 0},
		{"parts normal", normal, nil, read, false, "verified", 1, 2, 1, 1},
		{"all parts but finish lost", normal, nil, read, true, "unknown", 1, 2, 1, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p := &alipanWriteCase{reply: tc.reply, actual: tc.read, lost: tc.lost, tuple: alipanUploadBinding{body.Drive, "NewFile", "OwnedSession"}}
			reserved := false
			fence := func(alipanUploadIntent) error {
				if reserved {
					return ErrScope
				}
				reserved = true
				return nil
			}
			out := runAlipanOwnedCreate(t.Context(), body, tc.prior, data, fence, p, func(alipanUploadIntent, alipanUploadBinding) error { return nil })
			if out.State != tc.state || p.createCount != tc.create || p.partCount != tc.parts || p.completeCount != tc.finish || p.readCount != tc.downloads {
				t.Fatalf("wrong outcome=%v, create=%d parts=%d finish=%d read=%d", out, p.createCount, p.partCount, p.completeCount, p.readCount)
			}
			if tc.lost {
				again := runAlipanOwnedCreate(t.Context(), body, tc.prior, data, fence, p, func(alipanUploadIntent, alipanUploadBinding) error { return nil })
				if again.State != "unknown" || p.createCount != 1 || p.completeCount != 1 {
					t.Fatal("replayed unknown completion")
				}
			}
		})
	}
}

func TestAlipanOwnedCreateStopsBeforeBytesWhenIdentityCannotBeRecorded(t *testing.T) {
	data := []byte("not sent until the allocation identity is durably bound")
	a := alipanUploadIntent{"Drive", "Approved", "named.txt", len(data), fmt.Sprintf("%x", sha256.Sum256(data))}
	p := &alipanWriteCase{reply: alipanCreateFileReply{Drive: a.Drive, Parent: a.Parent, Name: a.Name, File: "File",
		Upload: "Session", Parts: []alipanCreatePart{{1, "https://owned/1"}}}}
	reserved, attempted := false, false
	reserve := func(x alipanUploadIntent) error {
		if reserved || x != a {
			return ErrScope
		}
		reserved = true
		return nil
	}
	remember := func(x alipanUploadIntent, b alipanUploadBinding) error {
		if !reserved || x != a || b != (alipanUploadBinding{"Drive", "File", "Session"}) {
			t.Fatal("binding attempted out of sequence")
		}
		attempted = true
		return ErrProvider
	}
	for i := 0; i < 2; i++ {
		got := runAlipanOwnedCreate(t.Context(), a, nil, data, reserve, p, remember)
		if got.State != "unknown" || !attempted || p.createCount != 1 || p.partCount != 0 || p.completeCount != 0 || p.readCount != 0 {
			t.Fatal("unbound upload was sent or replayed", got, p)
		}
	}
}

func TestAlipanOwnedCreateNeverCompletesOnUnconfirmedPartRoster(t *testing.T) {
	data := []byte("the server must confirm this exact part receipt")
	a := alipanUploadIntent{"Drive", "Approved", "named.txt", len(data), fmt.Sprintf("%x", sha256.Sum256(data))}
	p := &alipanWriteCase{
		reply: alipanCreateFileReply{Drive: a.Drive, Parent: a.Parent, Name: a.Name, File: "File",
			Upload: "Session", Parts: []alipanCreatePart{{1, "https://owned/1"}}},
		tuple: alipanUploadBinding{"Drive", "File", "Session"}, invalidPartReceipt: true,
	}
	begun := false
	reserve := func(alipanUploadIntent) error {
		if begun {
			return ErrScope
		}
		begun = true
		return nil
	}
	for range 2 {
		got := runAlipanOwnedCreate(t.Context(), a, nil, data, reserve, p, func(alipanUploadIntent, alipanUploadBinding) error { return nil })
		if got.State != "unknown" || p.createCount != 1 || p.partCount != 1 || p.verifyCount != 1 || p.completeCount != 0 || p.readCount != 0 {
			t.Fatalf("unconfirmed upload was finalized or replayed: %v %+v", got, p)
		}
	}
}
