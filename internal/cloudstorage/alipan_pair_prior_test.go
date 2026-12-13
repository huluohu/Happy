//go:build linux || darwin

package cloudstorage

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"
)

type alipanPriorTransport func(*http.Request) (*http.Response, error)

func (tr alipanPriorTransport) RoundTrip(r *http.Request) (*http.Response, error) { return tr(r) }

// A previous attempt at z must be seen before a newly planned a or the
// inbound row can cross the transfer boundary. Only the QR lease is staged.
func TestOwnedAlipanScheduledPrior(t *testing.T) {
	for _, mode := range []string{"clean", "other-parent", "other-name", "attempt", "bound", "other-account", "bound-only", "damaged", "wrong-grant", "wrong-parent", "changed-list", "late-reservation", "closed-journal"} {
		t.Run(mode, func(t *testing.T) {
			dir := filepath.Join(t.TempDir(), "journal")
			if err := os.Mkdir(dir, 0700); err != nil {
				t.Fatal(err)
			}
			marker := strings.Repeat("a4", 32)
			if err := os.WriteFile(filepath.Join(dir, alipanJournalMarker), []byte(marker+"\n"), 0600); err != nil {
				t.Fatal(err)
			}
			fp, err := AlipanOwnedJournalFingerprint(dir)
			if err != nil {
				t.Fatal(err)
			}
			const api, media = "https://127.0.0.1:19200", "https://127.0.0.1:19201"
			const owner, drive, folder, account = "manager", "drive", "folder", "account"
			digest := fmt.Sprintf("%x", sha256.Sum256([]byte("ok")))
			old := alipanUploadIntent{drive, folder, "z.bin", 2, digest}
			j, err := openAlipanOwnedJournal(dir, marker, "app", fp)
			if err != nil {
				t.Fatal(err)
			}
			seed := j.(*alipanFileJournal)
			key, err := seed.key(drive, folder, old.Name)
			if err != nil {
				t.Fatal(err)
			}
			switch mode {
			case "clean", "late-reservation", "closed-journal":
			case "bound-only", "damaged":
				suffix := ".bound"
				if mode == "damaged" {
					suffix = ".attempt"
				}
				if err := os.Symlink("absent", filepath.Join(dir, key+suffix)); err != nil {
					t.Fatal(err)
				}
			default:
				if mode == "other-parent" {
					old.Parent = "elsewhere"
				}
				if mode == "other-name" {
					old.Name = "elsewhere.bin"
				}
				if err := seed.reserve(old); err != nil {
					t.Fatal(err)
				}
				if mode == "bound" || mode == "other-account" {
					prior := account
					if mode == "other-account" {
						prior = "someone-else"
					}
					if err := seed.bind(old, prior, alipanUploadBinding{drive, "old-id", "prior-session"}); err != nil {
						t.Fatal(err)
					}
				}
			}
			if err := seed.anchor.root.Close(); err != nil {
				t.Fatal(err)
			}
			if mode == "closed-journal" {
				probe, ok := any(seed).(interface{ unreserved(string, string, string) bool })
				if !ok || probe.unreserved(drive, folder, old.Name) {
					t.Fatal("missing probe or assumed absence on a closed journal")
				}
				return
			}
			snapshot := func() map[string]string {
				t.Helper()
				entries, err := os.ReadDir(dir)
				if err != nil {
					t.Fatal(err)
				}
				got := map[string]string{}
				for _, entry := range entries {
					path := filepath.Join(dir, entry.Name())
					if entry.Type()&os.ModeSymlink != 0 {
						link, err := os.Readlink(path)
						if err != nil {
							t.Fatal(err)
						}
						got[entry.Name()] = link
						continue
					}
					data, err := os.ReadFile(path)
					if err != nil {
						t.Fatal(err)
					}
					got[entry.Name()] = string(data)
				}
				return got
			}
			before := snapshot()
			var lists, reads, creates, links, bodies, saves int
			files := map[string]string{"in-id": "in.bin"}
			tr := alipanPriorTransport(func(r *http.Request) (*http.Response, error) {
				respond := func(body string) (*http.Response, error) {
					return &http.Response{StatusCode: 200, ContentLength: int64(len(body)), Body: io.NopCloser(strings.NewReader(body))}, nil
				}
				reply := func(v any) (*http.Response, error) {
					data, e := json.Marshal(v)
					if e != nil {
						t.Fatal(e)
					}
					return respond(string(data))
				}
				if r.URL.String() == media+"/exact" {
					bodies++
					if r.Method != "GET" || r.Header.Get("Authorization") != "" {
						t.Fatal("unexpected media request")
					}
					return respond("ok")
				}
				if r.URL.Scheme+"://"+r.URL.Host != api || r.Header.Get("Authorization") != "Bearer owned-token" {
					t.Fatal("unexpected API request")
				}
				var in map[string]any
				if r.ContentLength > 0 && json.NewDecoder(r.Body).Decode(&in) != nil {
					t.Fatal("invalid payload")
				}
				id, _ := in["file_id"].(string)
				file := func(id string) map[string]any {
					return map[string]any{"drive_id": drive, "parent_file_id": folder, "file_id": id, "type": "file", "size": 2, "name": files[id]}
				}
				switch r.URL.Path {
				case "/oauth/users/scopes":
					user := account
					if mode == "wrong-grant" {
						user = "wrong"
					}
					return reply(map[string]any{"id": user, "scopes": []map[string]string{{"scope": "user:base"}, {"scope": "file:all:read"}, {"scope": "file:all:write"}}})
				case "/adrive/v1.0/user/getDriveInfo":
					return respond(`{"user_id":"account","default_drive_id":"drive"}`)
				case "/adrive/v1.0/openFile/list":
					lists++
					if in["parent_file_id"] != folder || in["drive_id"] != drive {
						t.Fatal("wrong listing boundary")
					}
					row := file("in-id")
					if mode == "wrong-parent" {
						row["parent_file_id"] = "other"
					}
					if mode == "changed-list" && lists == 2 {
						row["name"] = "changed.bin"
					}
					rows := []any{row}
					if files["a-id"] != "" {
						rows = append(rows, file("a-id"))
					}
					return reply(map[string]any{"items": rows})
				case "/adrive/v1.0/openFile/create":
					creates++
					name, _ := in["name"].(string)
					if (name != "a.bin" && name != "z.bin") || in["parent_file_id"] != folder || in["drive_id"] != drive || in["check_name_mode"] != "refuse" {
						t.Fatal("unexpected create")
					}
					id = name[:1] + "-id"
					files[id] = name
					return reply(map[string]any{"drive_id": drive, "parent_file_id": folder, "file_name": name, "file_id": id, "rapid_upload": true})
				case "/adrive/v1.0/openFile/get":
					return reply(file(id))
				case "/adrive/v1.0/openFile/getDownloadUrl":
					links++
					return reply(map[string]any{"url": media + "/exact", "method": "GET", "expiration": time.Now().Add(time.Minute).UTC().Format(time.RFC3339Nano)})
				default:
					t.Fatal("unexpected call", r.URL.Path)
					return nil, ErrScope
				}
			})
			c, err := NewAlipanOwnedNativeWriteProfile(api, media, "https://127.0.0.1:19202", "https://127.0.0.1:19203", "https://127.0.0.1:19204", "app", account, drive, folder, dir, marker, fp, tr)
			if err != nil {
				t.Fatal(err)
			}
			defer c.alipanWrite.journal.(*alipanFileJournal).anchor.root.Close()
			reader, err := c.reader("owned-token")
			if err != nil {
				t.Fatal(err)
			}
			reader.(*alipanReadContract).owner = account
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			c.lease = &browserLease{owner: owner, expires: time.Now().Add(time.Minute), ctx: ctx, cancel: cancel, reader: reader}
			defer c.Disconnect(owner)
			source, err := c.BindAlipanPairSchedule(ctx, owner, folder)
			if err != nil {
				t.Fatal(err)
			}
			work := BaiduPairWork{
				Local: "local", Active: func() bool { return true },
				Check: func(context.Context) error { return nil },
				Roster: []BaiduPairLocal{{Name: "z.bin", Bytes: 2, SHA256: digest}, {Name: "a.bin", Bytes: 2, SHA256: digest}},
				ValidateImport: func(name string) bool { return name == "in.bin" },
				Read: func(_ context.Context, f BaiduPairLocal) ([]byte, error) {
					reads++
					if mode == "late-reservation" && reads == 1 {
						if err := c.alipanWrite.journal.reserve(alipanUploadIntent{drive, folder, f.Name, 2, digest}); err != nil {
							t.Fatal(err)
						}
					}
					return []byte("ok"), nil
				},
				Save: func(_ context.Context, d Download) (string, error) {
					saves++
					if d.Entry.Name != "in.bin" || string(d.Data) != "ok" {
						t.Fatal("wrong import")
					}
					return "verified", nil
				},
			}
			result, err := source.RunPair(ctx, work)
			switch mode {
			case "clean", "other-parent", "other-name":
				if err != nil || result.Stopped || result.Uploaded != 2 || result.Imported != 1 || reads != 2 || creates != 2 || links != 3 || bodies != 3 || saves != 1 {
					t.Fatal("fresh transfer blocked", result, err, reads, creates, links, bodies, saves)
				}
				return
			case "late-reservation":
				if !errors.Is(err, ErrAlipanPairUploadUnknown) || reads != 1 || creates+links+bodies+saves != 0 {
					t.Fatal("final reservation bypassed", result, err)
				}
				return
			case "wrong-grant", "wrong-parent", "changed-list":
				if err == nil || errors.Is(err, ErrAlipanPairUploadUnknown) {
					t.Fatal("reported a journal result before scope validation", result, err)
				}
			default:
				want := []baiduPairStep{{"a.bin", "upload", "not-started"}, {"z.bin", "upload", "unknown"}, {"in.bin", "import", "not-started"}}
				if !errors.Is(err, ErrAlipanPairUploadUnknown) || lists != 2 || !result.Stopped || !reflect.DeepEqual(result.Steps, want) {
					t.Fatal("missing prior barrier", result, err, lists)
				}
			}
			if reads+creates+links+bodies+saves != 0 || result.Uploaded+result.Imported != 0 || !reflect.DeepEqual(snapshot(), before) {
				t.Fatal("earlier transfer or journal mutation", reads, creates, links, bodies, saves)
			}
		})
	}
}
