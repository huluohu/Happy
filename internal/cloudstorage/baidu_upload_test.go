//go:build linux || darwin

package cloudstorage

import (
	"context"
	"crypto/md5"
	"crypto/sha256"
	"errors"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

func TestBaiduUploadIntentBytesAndRestartFence(t *testing.T) {
	d, e := filepath.EvalSymlinks(t.TempDir())
	if e != nil {
		t.Fatal(e)
	}
	p := filepath.Join(d, "journal")
	if e = os.Mkdir(p, 0700); e != nil {
		t.Fatal(e)
	}
	identity := strings.Repeat("a", 64)
	if err := os.WriteFile(filepath.Join(p, "baidu-journal.identity"), []byte(identity+"\n"), 0600); err != nil {
		t.Fatal(err)
	}
	f, e := openBaiduUploadFence(p, identity)
	if e != nil {
		t.Fatal(e)
	}
	c := &BrowserConnection{provider: "baidu", clock: time.Now, baiduUpload: &baiduBrowserUpload{app: "approved-app", fence: f}}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	c.lease = &browserLease{owner: "owner", ctx: ctx, cancel: cancel, reader: &BaiduApprovedCatalog{folder: "/approved"}, expires: time.Now().Add(time.Minute)}
	original := []byte("synthetic product input")
	digest := fmt.Sprintf("%x", sha256.Sum256(original))
	for _, name := range []string{"/escape", "../escape", "..", "x\\evil", " ", strings.Repeat("x", 201)} {
		if _, e = c.PrepareBaiduUpload("owner", "", name, digest, len(original)); e == nil {
			t.Fatal("unsafe name", name)
		}
	}
	ticket, e := c.PrepareBaiduUpload("owner", "", "owned.txt", digest, len(original))
	if e != nil {
		t.Fatal(e)
	}
	if _, e = c.CommitBaiduUpload(ctx, "wrong owner", ticket, original); e == nil {
		t.Fatal("other owner")
	}
	altered := append([]byte{}, original...)
	altered[0] = '!'
	if _, e = c.CommitBaiduUpload(ctx, "owner", ticket, altered); e == nil {
		t.Fatal("accepted changed bytes")
	}
	if _, e = c.CommitBaiduUpload(ctx, "owner", ticket, original); e == nil {
		t.Fatal("accepted consumed ticket")
	}
	if files, _ := os.ReadDir(p); len(files) != 1 {
		t.Fatal("invalid input wrote journal")
	}
	if f.priorExactBaidu("approved-app", "/approved", "owned.txt", digest, len(original)) {
		t.Fatal("unattempted file had a prior reservation")
	}
	if e = f.reserveBaidu("approved-app", "/approved", "owned.txt", digest, len(original)); e != nil {
		t.Fatal(e)
	}
	restarted, e := openBaiduUploadFence(p, identity)
	if e != nil {
		t.Fatal(e)
	}
	if !restarted.priorExactBaidu("approved-app", "/approved", "owned.txt", digest, len(original)) ||
		restarted.priorExactBaidu("approved-app", "/approved", "owned.txt", digest, len(original)+1) ||
		restarted.priorExactBaidu("approved-app", "/approved", "owned.txt", strings.Repeat("b", 64), len(original)) ||
		restarted.priorExactBaidu("approved-app", "/wrong", "owned.txt", digest, len(original)) {
		t.Fatal("prior-reservation readback did not bind exact scope and bytes")
	}
	if e = restarted.reserveBaidu("approved-app", "/approved", "OWNED.txt", digest, len(original)); e != ErrBaiduUploadReserved {
		t.Fatal("restart allowed repeat", e)
	}
	ticket, e = c.PrepareBaiduUpload("owner", "", "owned.txt", digest, len(original))
	if e != nil {
		t.Fatal(e)
	}
	got, e := c.CommitBaiduUpload(ctx, "owner", ticket, original)
	if e != nil || got.Status != "reserved" {
		t.Fatal("durable reservation lost", got, e)
	}
	originalJournal := p + ".kept"
	if e := os.Rename(p, originalJournal); e != nil {
		t.Fatal(e)
	}
	refuses := func() {
		t.Helper()
		if _, err := openBaiduUploadFence(p, identity); err == nil {
			t.Fatal("replacement or missing journal was admitted after restart")
		}
		if err := restarted.reserveBaidu("approved-app", "/approved", "other.txt", digest, len(original)); err != ErrBaiduUploadReserved {
			t.Fatal("running gateway accepted a substituted journal", err)
		}
	}
	refuses()
	if e := os.Mkdir(p, 0700); e != nil {
		t.Fatal(e)
	}
	refuses()
	marker := filepath.Join(p, "baidu-journal.identity")
	if e := os.WriteFile(marker, []byte(strings.Repeat("b", 64)+"\n"), 0600); e != nil {
		t.Fatal(e)
	}
	refuses()
	if e := os.Remove(marker); e != nil {
		t.Fatal(e)
	}
	if e := os.Symlink(filepath.Join(originalJournal, "baidu-journal.identity"), marker); e != nil {
		t.Fatal(e)
	}
	refuses()
	if e := os.Rename(p, p+".rejected"); e != nil {
		t.Fatal(e)
	}
	if e := os.Rename(originalJournal, p); e != nil {
		t.Fatal(e)
	}
	restored, e := openBaiduUploadFence(p, identity)
	if e != nil {
		t.Fatal(e)
	}
	if err := restored.reserveBaidu("approved-app", "/approved", "owned.txt", digest, len(original)); err != ErrBaiduUploadReserved {
		t.Fatal("original fence did not survive restore", err)
	}
	entry := filepath.Join(p, baiduAttemptEntry("approved-app", "/approved", "owned.txt"))
	if err := os.Rename(entry, entry+".other"); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(entry+".other", entry); err != nil {
		t.Fatal(err)
	}
	if restored.priorExactBaidu("approved-app", "/approved", "owned.txt", digest, len(original)) {
		t.Fatal("symlink minted prior-record evidence")
	}
	if err := restored.reserveBaidu("approved-app", "/approved", "owned.txt", digest, len(original)); err != ErrBaiduUploadReserved {
		t.Fatal("ambiguous local custody must still fence replay", err)
	}
}

func TestBaiduUploadPartitionAndValidateNeededSet(t *testing.T) {
	payload := make([]byte, BaiduUploadLimit)
	for i := range payload {
		payload[i] = byte(i/baiduUploadPartSize + 1)
	}
	for _, n := range []int{1, baiduUploadPartSize, 2*baiduUploadPartSize + 1, BaiduUploadLimit} {
		parts, hashes := baiduUploadBlocks(payload[:n])
		if len(parts) != (n+baiduUploadPartSize-1)/baiduUploadPartSize || len(parts) != len(hashes) {
			t.Fatalf("wrong number of parts for %d bytes", n)
		}
		for i, part := range parts {
			start := i * baiduUploadPartSize
			end := min(start+baiduUploadPartSize, n)
			if !slices.Equal(payload[start:end], part) || hashes[i] != fmt.Sprintf("%x", md5.Sum(part)) {
				t.Fatalf("incorrect part %d or digest", i)
			}
		}
	}
	wanted := []int{3, 1}
	ordered, ok := baiduNeededParts(wanted, 4)
	if !ok || !slices.Equal(ordered, []int{1, 3}) || !slices.Equal(wanted, []int{3, 1}) {
		t.Fatal("provider partial set was altered or not normalized")
	}
	for _, invalid := range [][]int{nil, {-1}, {4}, {1, 1}, {0, 1, 2, 3, 4}} {
		if _, ok := baiduNeededParts(invalid, 4); ok {
			t.Fatalf("invalid set accepted: %v", invalid)
		}
	}
	if _, ok := baiduNeededParts([]int{}, 4); !ok {
		t.Fatal("explicit no-missing-block receipt should be supported")
	}
}

func TestBaiduPriorAttemptRequiresOriginalCustodyAndCanonicalRecord(t *testing.T) {
	base, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	const app, folder, name = "approved-app", "/approved", "owned.txt"
	identity := strings.Repeat("a", 64)
	journal := filepath.Join(base, "journal")
	makeRoot := func() {
		t.Helper()
		if err := os.Mkdir(journal, 0700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(journal, baiduFenceMarker), []byte(identity+"\n"), 0600); err != nil {
			t.Fatal(err)
		}
	}
	makeRoot()
	pin, err := BaiduUploadJournalFingerprint(journal)
	if err != nil {
		t.Fatal(err)
	}
	fence, err := openBaiduUploadFence(journal, identity, pin)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = fence.(*pinnedBaiduFence).root.Close() })
	digest, changed := strings.Repeat("a", 64), strings.Repeat("b", 64)
	assert := func(digest string, size int, want baiduPriorAttempt) {
		t.Helper()
		if got := fence.lookupPriorBaidu(app, folder, name, digest, size); got != want {
			t.Fatalf("reservation state = %v, wanted %v", got, want)
		}
	}
	assert(digest, 4, baiduPriorAbsent)
	if err = fence.reserveBaidu(app, folder, name, digest, 4); err != nil {
		t.Fatal(err)
	}
	assert(digest, 4, baiduPriorExact)
	assert(changed, 4, baiduPriorDifferent)
	assert(digest, 5, baiduPriorDifferent)
	file := filepath.Join(journal, baiduAttemptEntry(app, folder, name))
	if err := os.WriteFile(file, []byte("v1 04 "+digest+"\n"), 0600); err != nil {
		t.Fatal(err)
	}
	assert(digest, 4, baiduPriorUnavailable)
	if err := os.Rename(journal, journal+".original"); err != nil {
		t.Fatal(err)
	}
	makeRoot() // Same marker, different root; an ENOENT here does not mean absent.
	assert(digest, 4, baiduPriorUnavailable)
}

func TestBaiduTimedWriteGrantRejection(t *testing.T) {
	const denied = `{"errno":-6}`
	const expired = `{"errno":20016}`
	const invalid = `{"errno":20017}`
	const name, body = "pending.txt", "pending"
	for _, tc := range []struct {
		name, stage, reply string
		replace            bool
	}{
		{"precreate denied", "precreate", denied, false},
		{"create denied", "create", denied, false},
		{"late create denial", "create", denied, true},
		{"expired precreate", "precreate", expired, false},
		{"invalid create", "create", invalid, false},
		{"expired part", "upload", expired, false},
		{"late invalid part", "upload", invalid, true},
		{"part rate limit", "upload", `{"errno":31034}`, false},
		{"late expired create", "create", expired, true},
		{"lost create receipt", "create", "", false},
		{"temporary failure", "precreate", `{"errno":-1}`, false},
		{"malformed denial", "create", `{"errno":-6,"errno":0}`, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir, err := filepath.EvalSymlinks(t.TempDir())
			if err != nil {
				t.Fatal(err)
			}
			dir = filepath.Join(dir, "journal")
			if err = os.Mkdir(dir, 0700); err != nil {
				t.Fatal(err)
			}
			identity := strings.Repeat("a", 64)
			if err = os.WriteFile(filepath.Join(dir, baiduFenceMarker), []byte(identity+"\n"), 0600); err != nil {
				t.Fatal(err)
			}
			open := func() *baiduFileFence {
				t.Helper()
				f, e := openBaiduUploadFence(dir, identity)
				if e != nil {
					t.Fatal(e)
				}
				return f.(*baiduFileFence)
			}
			fence := open()
			defer func() {
				if fence != nil {
					_ = fence.root.Close()
				}
			}()
			var c *BrowserConnection
			var replacement *browserLease
			var writes []string
			terminal := false
			c, _ = ownedDeviceBatch(t, func(r *http.Request) (*http.Response, error) {
				if terminal {
					t.Fatal("provider call after rejection or lost response")
				}
				method := r.URL.Query().Get("method")
				if r.Method == http.MethodGet {
					switch method {
					case "uinfo":
						return deviceBatchResponse(`{"errno":0,"uk":71}`)
					case "list":
						return deviceBatchResponse(`{"errno":0,"list":[]}`)
					}
				}
				if method == "upload" {
					q := r.URL.Query()
					if tc.stage != "upload" || r.Method != http.MethodPost || r.URL.Host != "d.pcs.baidu.com" ||
						r.URL.Path != "/rest/2.0/pcs/superfile2" || q.Get("partseq") != "0" ||
						q.Get("uploadid") != "owned-ready" || q.Get("path") != "/approved/"+name {
						t.Fatal("unexpected part target")
					}
				} else if r.Method != http.MethodPost || r.URL.Path != "/rest/2.0/xpan/file" || r.ParseForm() != nil ||
					r.PostForm.Get("path") != "/approved/"+name || r.PostForm.Get("rtype") != "0" {
					t.Fatal("unexpected target")
				}
				writes = append(writes, method)
				if method != tc.stage {
					if method != "precreate" || len(writes) != 1 {
						t.Fatal("unexpected write")
					}
					if tc.stage == "upload" {
						return deviceBatchResponse(`{"errno":0,"return_type":1,"uploadid":"owned-ready","block_list":[0]}`)
					}
					return deviceBatchResponse(`{"errno":0,"return_type":1,"uploadid":"owned-ready","block_list":[]}`)
				}
				terminal = true
				if tc.replace {
					c.mu.Lock()
					c.lease = replacement
					c.mu.Unlock()
				}
				if tc.reply == "" {
					return nil, errors.New("owned response lost")
				}
				return deviceBatchResponse(tc.reply)
			})
			c.baiduUpload.fence = fence
			c.baiduUpload.currentData = func() bool { return true }
			c.lease.baiduDirectoryGrant = strings.Repeat("a", 43)
			next, stop := context.WithCancel(t.Context())
			defer stop()
			replacement = &browserLease{owner: "owner", reader: c.lease.reader, ctx: next, cancel: stop, expires: time.Now().Add(time.Minute), baiduDirectoryGrant: strings.Repeat("b", 43)}
			app, folder := c.baiduUpload.app, c.folder
			prior := strings.Repeat("c", 64)
			if err = fence.reserveBaidu(app, folder, "older.txt", prior, 4); err != nil {
				t.Fatal(err)
			}
			source, err := c.BindBaiduScheduledUpload("owner", folder)
			if err != nil {
				t.Fatal(err)
			}
			job, err := source.WithWriteAccount(t.Context())
			if err != nil {
				t.Fatal(err)
			}
			run := func() (BaiduScheduledUploadRound, error) {
				return job.UploadMissing(t.Context(), []BaiduCompareFile{{Name: name, Data: []byte(body)}}, func() bool { return true }, func(context.Context) error { return nil })
			}
			out, err := run()
			rejected := tc.reply == denied || tc.reply == expired || tc.reply == invalid
			want := []string{"precreate"}
			if tc.stage != "precreate" {
				want = append(want, tc.stage)
			}
			if !terminal || !slices.Equal(writes, want) || out != (BaiduScheduledUploadRound{CheckName: name}) ||
				!errors.Is(err, ErrBaiduScheduledWrite) || (rejected && !errors.Is(err, ErrBaiduUploadUncertain)) ||
				errors.Is(err, ErrBaiduGrant) != rejected {
				t.Fatalf("missing exact uncertainty or authorization decision: writes=%v result=%+v err=%v", writes, out, err)
			}
			st := c.Status("owner")
			switch {
			case tc.replace:
				if !st.Connected || st.BaiduGrantID != replacement.baiduDirectoryGrant || next.Err() != nil {
					t.Fatal("retired new authorization")
				}
			case rejected:
				if st.Connected || st.BaiduGrantID != "" || source.Context().Err() == nil {
					t.Fatal("rejected grant still connected")
				}
			default:
				if !st.Connected || !job.Active() {
					t.Fatal("ambiguous response cleared approval")
				}
			}
			if rejected {
				if retry, e := run(); !errors.Is(e, ErrScope) || retry != (BaiduScheduledUploadRound{}) {
					t.Fatal("rejected job remained usable")
				}
			}
			if err = fence.root.Close(); err != nil {
				t.Fatal(err)
			}
			fence = nil
			fresh := open()
			defer fresh.root.Close()
			sum := fmt.Sprintf("%x", sha256.Sum256([]byte(body)))
			if !fresh.priorExactBaidu(app, folder, name, sum, len(body)) || !fresh.priorExactBaidu(app, folder, "older.txt", prior, 4) {
				t.Fatal("cold reopen did not retain both reservations")
			}
		})
	}
}

func TestBaiduMultipartReceiptWithoutErrno(t *testing.T) {
	const name, content, token = "owned-verified.txt", "approved multipart fixture", "fixture-token"
	partDigest := fmt.Sprintf("%x", md5.Sum([]byte(content)))
	fullDigest := fmt.Sprintf("%x", sha256.Sum256([]byte(content)))
	const requestID = "2033381801001568557"
	for _, tc := range []struct {
		name, reply            string
		verified, rejectsGrant bool
	}{
		{"provider reply", fmt.Sprintf(`{"md5":%q,"request_id":%s}`, partDigest, requestID), true, false},
		{"provider string request id", fmt.Sprintf(`{"md5":%q,"request_id":%q}`, partDigest, requestID), true, false},
		{"explicit success", fmt.Sprintf(`{"errno":0,"md5":%q}`, partDigest), true, false},
		{"explicit null", fmt.Sprintf(`{"errno":null,"md5":%q,"request_id":%s}`, partDigest, requestID), false, false},
		{"missing request id", fmt.Sprintf(`{"md5":%q}`, partDigest), false, false},
		{"invalid request id", fmt.Sprintf(`{"md5":%q,"request_id":"not-a-provider-id"}`, partDigest), false, false},
		{"wrong digest", fmt.Sprintf(`{"md5":%q,"request_id":%s}`, strings.Repeat("b", 32), requestID), false, false},
		{"missing digest", fmt.Sprintf(`{"request_id":%s}`, requestID), false, false},
		{"explicit expiry", fmt.Sprintf(`{"errno":20016,"md5":%q,"request_id":%s}`, partDigest, requestID), false, true},
		{"ambiguous path or expiry", fmt.Sprintf(`{"errno":31024,"md5":%q,"request_id":%s}`, partDigest, requestID), false, false},
		{"alternate error", fmt.Sprintf(`{"error_code":111,"md5":%q,"request_id":%s}`, partDigest, requestID), false, false},
		{"conflicting outcome", fmt.Sprintf(`{"errno":0,"error_no":5,"md5":%q,"request_id":%s}`, partDigest, requestID), false, false},
		{"OAuth refusal", fmt.Sprintf(`{"error":"invalid_grant","md5":%q,"request_id":%s}`, partDigest, requestID), false, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var steps []string
			var meta int
			tr := verifyGrantFixtureTransport(func(r *http.Request) (*http.Response, error) {
				q := r.URL.Query()
				if q.Get("access_token") != token {
					t.Fatal("unexpected provider grant")
				}
				step := q.Get("method")
				if step == "" {
					step = "content"
				}
				steps = append(steps, step)
				switch step {
				case "list":
					return deviceBatchResponse(`{"errno":0,"list":[]}`)
				case "precreate":
					return deviceBatchResponse(`{"errno":0,"return_type":1,"uploadid":"owned-part","block_list":[0]}`)
				case "upload":
					if r.Method != http.MethodPost || r.URL.Host != "d.pcs.baidu.com" || r.URL.Path != "/rest/2.0/pcs/superfile2" ||
						q.Get("path") != "/approved/"+name || q.Get("partseq") != "0" || q.Get("uploadid") != "owned-part" {
						t.Fatal("unexpected part request")
					}
					return deviceBatchResponse(tc.reply)
				case "create":
					if !tc.verified || r.ParseForm() != nil || r.PostForm.Get("uploadid") != "owned-part" ||
						r.PostForm.Get("path") != "/approved/"+name || r.PostForm.Get("rtype") != "0" {
						t.Fatal("unexpected final write")
					}
					return deviceBatchResponse(fmt.Sprintf(`{"errno":0,"fs_id":42,"path":"/approved/%s","size":%d,"isdir":0}`, name, len(content)))
				case "filemetas":
					meta++
					link := ""
					if meta == 1 {
						link = `,"dlink":"https://d.pcs.baidu.com/file/fixture"`
					}
					return deviceBatchResponse(fmt.Sprintf(`{"errno":0,"list":[{"fs_id":42,"path":"/approved/%s","filename":"%s","isdir":0,"size":%d,"md5":%q%s}]}`, name, name, len(content), partDigest, link))
				case "content":
					return deviceBatchResponse(content)
				default:
					t.Fatal("unplanned request")
					return nil, ErrScope
				}
			})
			c, err := newBaiduApprovedCatalog(baiduAPIOrigin, "/approved", token, tr)
			if err != nil {
				t.Fatal(err)
			}
			receipt, err := c.sendBaiduUpload(t.Context(), name, []byte(content), fullDigest, true, ctxAliveBaidu)
			want := []string{"list", "precreate", "upload"}
			if tc.verified {
				want = append(want, "create", "filemetas", "content", "filemetas")
				if err != nil || receipt.Status != "stored" || receipt.ID != "42" || receipt.SHA256 != fullDigest {
					t.Fatalf("valid part never reached exact verified final receipt: %v (%v)", err, steps)
				}
			} else if receipt != (BaiduUploadReceipt{}) || !errors.Is(err, ErrBaiduUploadUncertain) || errors.Is(err, ErrBaiduGrant) != tc.rejectsGrant {
				t.Fatalf("unexpected receipt or classification: %+v %v", receipt, err)
			}
			if !slices.Equal(steps, want) {
				t.Fatalf("unexpected replay or missing stage %v, wanted %v", steps, want)
			}
		})
	}
}
