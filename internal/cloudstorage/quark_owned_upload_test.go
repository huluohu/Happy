//go:build linux || darwin

package cloudstorage

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

type quarkUploadFixture struct {
	finish, rival, lost, lie quarkUploadStage
	actual                   []byte
	calls                    []quarkUploadStage
	reads                    int
	forge                    bool
}

func (p *quarkUploadFixture) createOnly(_ context.Context, s quarkUploadStage, a quarkUploadIntent, token string, data []byte) (quarkUploadReply, error) {
	p.calls = append(p.calls, s)
	if (s == quarkPreflight && token != "") || (s != quarkPreflight && token != "transfer-record") ||
		(s == quarkTransfer && !quarkUploadMatches(data, a)) || (s != quarkTransfer && len(data) != 0) {
		panic("incorrect stage binding")
	}
	r := quarkUploadReply{Folder: a.Folder, Name: a.Name}
	if s == p.rival {
		p.actual = []byte("rival")
		r.State = "kept"
		return r, nil
	}
	if s == p.finish {
		p.actual = []byte("reviewed")
		if s == p.lost {
			return quarkUploadReply{}, errors.New("terminal reply lost")
		}
		r.State, r.File = "created-fid", "new-fid"
		if s == p.lie {
			r.File = "transfer-record"
			r.Record = "transfer-record"
		}
		return r, nil
	}
	r.State, r.Record = "continue", "transfer-record"
	return r, nil
}
func (p *quarkUploadFixture) readExact(_ context.Context, folder, file string) (quarkUploadReadback, error) {
	p.reads++
	if folder != "pinned-dir" || file != "new-fid" {
		panic("readback by wrong FID or folder")
	}
	data := append([]byte(nil), p.actual...)
	if p.forge {
		data[0] ^= 1
	}
	return quarkUploadReadback{folder, Download{Entry: Entry{ID: file, Name: "note.bin", Kind: KindBinary, Bytes: int64(len(data))}, Data: data, SHA256: fmt.Sprintf("%x", sha256.Sum256(p.actual))}}, nil
}

func quarkUploadJournalFixture(t *testing.T) (string, string, func() quarkUploadJournal) {
	t.Helper()
	dir := t.TempDir()
	if e := os.Chmod(dir, 0700); e != nil {
		t.Fatal(e)
	}
	const profile = "owned-account"
	id := strings.Repeat("a", 64)
	if e := os.WriteFile(filepath.Join(dir, quarkOwnedJournalMarker), []byte(id+"\n"), 0600); e != nil {
		t.Fatal(e)
	}
	return dir, id, func() quarkUploadJournal {
		j, e := openQuarkOwnedJournal(dir, id, profile)
		if e != nil {
			t.Fatal(e)
		}
		t.Cleanup(func() { _ = j.(*quarkFileJournal).anchor.root.Close() })
		return j
	}
}

func TestQuarkOwnedUploadPathsAndDurableFences(t *testing.T) {
	ctx := context.Background()
	data := []byte("reviewed")
	a := quarkUploadIntent{"pinned-dir", "note.bin", len(data), fmt.Sprintf("%x", sha256.Sum256(data))}
	stages := []quarkUploadStage{quarkPreflight, quarkHash, quarkTransfer}
	for i, stage := range stages {
		for _, mode := range []string{"verified", "kept", "lost", "forged", "bad-readback"} {
			t.Run(string(stage)+"/"+mode, func(t *testing.T) {
				_, _, open := quarkUploadJournalFixture(t)
				p := &quarkUploadFixture{finish: stage}
				want := mode
				switch mode {
				case "kept":
					p.rival = stage
				case "lost":
					p.lost = stage
					want = "unknown"
				case "forged":
					p.lie = stage
					want = "unknown"
				case "bad-readback":
					p.forge = true
					want = "unknown"
				}
				got := runQuarkOwnedUpload(ctx, a, nil, data, open(), p)
				if got.State != want || !reflect.DeepEqual(p.calls, stages[:i+1]) {
					t.Fatalf("got %+v; calls %v", got, p.calls)
				}
				if mode == "kept" && string(p.actual) != "rival" {
					t.Fatal("rival overwritten")
				}
				if mode == "verified" && got.SHA256 != a.Digest {
					t.Fatal("absent byte proof")
				}
				b, e := open().find(a.Folder, a.Name)
				if mode == "verified" || mode == "bad-readback" {
					p.forge = false
					if e != nil || checkQuarkOwnedUpload(ctx, b, p).State != "verified" {
						t.Fatal("durable exact readback failed")
					}
				} else if e == nil {
					t.Fatal("no valid FID should be bound")
				}
				p.calls = nil
				variant := a
				variant.Name = "NOTE.BIN"
				if result := runQuarkOwnedUpload(ctx, variant, nil, data, open(), p); result.State != "unknown" || len(p.calls) != 0 {
					t.Fatalf("same name replay got %+v / %v", result, p.calls)
				}
			})
		}
	}
	t.Run("known namesake and edited body never reach provider", func(t *testing.T) {
		_, _, open := quarkUploadJournalFixture(t)
		p := &quarkUploadFixture{finish: quarkPreflight}
		if r := runQuarkOwnedUpload(ctx, a, []Entry{{Name: "NOTE.BIN"}}, data, open(), p); r.State != "kept" {
			t.Fatalf("%+v", r)
		}
		if r := runQuarkOwnedUpload(ctx, a, nil, []byte("changed!"), open(), p); r.State != "not-started" || len(p.calls) != 0 {
			t.Fatalf("%+v / %v", r, p.calls)
		}
	})
}

func TestQuarkOwnedWriteBrowserRejectsCopiedJournal(t *testing.T) {
	dir, id, _ := quarkUploadJournalFixture(t)
	info, e := os.Stat(dir)
	if e != nil {
		t.Fatal(e)
	}
	run := func(context.Context, string, string, *os.Root) (string, []byte, error) {
		t.Fatal("unexpected provider call")
		return "", nil, ErrScope
	}
	peer := QuarkOwnedWriteFixture{
		CreateOnly: func(context.Context, QuarkOwnedUploadStage, QuarkOwnedUploadIntent, string, []byte) (QuarkOwnedUploadReply, error) {
			t.Fatal("unexpected create")
			return QuarkOwnedUploadReply{}, ErrScope
		},
		ReadExact: func(context.Context, string, string) (QuarkOwnedUploadReadback, error) {
			t.Fatal("unexpected read")
			return QuarkOwnedUploadReadback{}, ErrScope
		},
	}
	if c, e := NewQuarkOwnedWriteBrowser("pinned-dir", "owned only", t.TempDir(), nil, run, dir, id, "owned-account", info, peer); e != nil {
		t.Fatal("original journal rejected", e)
	} else {
		defer c.write.journal.(*quarkFileJournal).close()
		if c.Status("admin").Connected {
			t.Fatal("original journal restores consent")
		}
	}
	copy := t.TempDir()
	if e := os.Chmod(copy, 0700); e != nil {
		t.Fatal(e)
	}
	if e := os.WriteFile(filepath.Join(copy, quarkOwnedJournalMarker), []byte(id+"\n"), 0600); e != nil {
		t.Fatal(e)
	}
	if c, e := NewQuarkOwnedWriteBrowser("pinned-dir", "owned only", t.TempDir(), nil, run, copy, id, "owned-account", info, peer); e == nil || c != nil {
		t.Fatal("copied marker gained write authority")
	}
}
