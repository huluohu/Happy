//go:build linux || darwin

package cloudstorage

import (
	"bytes"
	"context"
	"crypto/md5"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"maps"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

func TestBaiduColdPairSettlementRequiresExactBytes(t *testing.T) {
	const replayRootKey = "HAPPY_BAIDU_SETTLEMENT_REPLAY_ROOT"
	const replayPinKey = "HAPPY_BAIDU_SETTLEMENT_PIN"
	const replayAccountKey = "HAPPY_BAIDU_SETTLEMENT_REPLAY_ACCOUNT"
	const owner, app, folder, token = "owner", "approved-app", "/approved", "only-owned-fixture"
	const lostName, original, changed = "lost.txt", "exact original", "wrong namesake"
	const earlierName, earlier = "a-new.txt", "original independent next bytes"
	const incomingName, incoming = "pending.txt", "independent remote file"
	digest := fmt.Sprintf("%x", sha256.Sum256([]byte(original)))
	proof := BaiduFileDigest{Name: lostName, SHA256: digest, Size: len(original)}
	for _, tc := range []struct {
		name, remote, comparison         string
		seedLost, wantStopped, wantDrift bool
		journalEdge, earlier             string
	}{
		{"outbound prior absent blocks earlier new file", "", "", true, true, false, "", "outbound"},
		{"outbound prior namesake differs", changed, "", true, true, false, "", "outbound"},
		{"outbound prior local bytes changed", "", "", true, true, false, "different-local", "outbound"},
		{"outbound prior record malformed", "", "", true, true, false, "malformed", "outbound"},
		{"outbound prior disappears after exact read", original, "", true, true, true, "", "outbound"},
		{"outbound exact prior permits only the new file", original, "", true, false, false, "", "outbound"},
		{"outbound ordinary namesake stays untouched", changed, "", false, false, false, "", "outbound"},
		{"history-confirmed", original, "", false, false, false, "", "history-confirmed"},
		{"history-uncertain", original, "", false, false, false, "", "history-uncertain"},
		{"wrong same-name bytes", changed, "conflict", true, true, false, "", ""},
		{"exact remote bytes", original, "equal", true, false, false, "", ""},
		{"ordinary namesake without reservation", changed, "conflict", false, false, false, "", ""},
		{"exact namesake disappears from the fresh roster", original, "equal", true, false, true, "", ""},
		{"cold journal contains malformed attempt", original, "", true, false, false, "malformed", ""},
		{"cold journal has prior same name but local bytes changed", original, "", true, false, false, "different-local", ""},
		{"cold absent original must fence a newly earlier local upload", "", "", true, false, false, "", "fenced"},
		{"earlier local upload without prior uncertainty can proceed", original, "", false, false, false, "", "normal"},
		{"account changes during pair precreate", original, "", false, false, false, "", "account-precreate"},
		{"account changes during scheduled upload precreate", original, "", false, false, false, "", "single-precreate"},
		{"account changes while downloading after a verified upload", original, "", false, false, false, "", "account-download"},
		{"retiring the grant at precreate preserves the cold write fence", original, "", false, false, false, "", "revoked-precreate"},
		{"cold local copy requires fresh matching account and moves each direction once", original, "", false, false, false, "", "copied"},
		{"cold local copy requires fresh matching account and moves each direction once with host journal", original, "", false, false, false, "", "copied"},
		{"protected remote-absent old name is not a pending upload", "", "", true, false, false, "", "protected"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			root := os.Getenv(replayRootKey)
			replay := root != ""
			history := strings.HasPrefix(tc.earlier, "history-")
			if replay && (!history && tc.earlier != "copied" || !filepath.IsAbs(root) || os.Getenv(replayAccountKey) == "") {
				t.Fatal("invalid child fixture descriptor")
			}
			if !replay {
				var err error
				root, err = filepath.EvalSymlinks(t.TempDir())
				if err != nil {
					t.Fatal(err)
				}
			}
			var err error
			journal := filepath.Join(root, "journal")
			remoteOutput := filepath.Join(root, "owned-created")
			identity := strings.Repeat("f", 64)
			if !replay {
				if err := os.Mkdir(journal, 0700); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(filepath.Join(journal, "baidu-journal.identity"), []byte(identity+"\n"), 0600); err != nil {
					t.Fatal(err)
				}
			}
			reopenFence := func() baiduUploadFence {
				t.Helper()
				f, err := openBaiduUploadFence(journal, identity)
				if err != nil {
					t.Fatal(err)
				}
				t.Cleanup(func() { _ = f.(*baiduFileFence).root.Close() })
				return f
			}

			writes, saved, incomingBodies, namesakeBodies := 0, 0, 0, 0
			var earlierCalls, listCalls int
			accountUK := 761
			var copiedFiles string
			var earlierStaged, earlierCreated bool
			var stagedProviderBytes []byte
			var revokeAfterPrecreate func()
			visible := ""
			var dropAfterBody, droppedFromRoster, switchAfterBody bool
			local := map[string]string{lostName: original}
			transport := verifyGrantFixtureTransport(func(req *http.Request) (*http.Response, error) {
				if replay && (req.Method != http.MethodGet || req.URL.Path == "/file/"+incomingName) {
					t.Fatalf("cold repeat attempted another transfer: %s %s", req.Method, req.URL.Path)
				}
				q := req.URL.Query()
				if q.Get("access_token") != token {
					t.Fatalf("wrong synthetic grant at %q", req.URL.Path)
				}
				if req.Method == http.MethodPost && tc.earlier != "" {
					remote := folder + "/" + earlierName
					switch q.Get("method") {
					case "precreate", "create":
						if req.URL.Host != "baidu-owned.invalid" || req.URL.Path != "/rest/2.0/xpan/file" || req.ParseForm() != nil {
							t.Fatal("unexpected owned transfer envelope")
						}
						if req.PostForm.Get("path") == remote {
							earlierCalls++
							if req.PostForm.Get("rtype") != "0" || req.PostForm.Get("size") != fmt.Sprint(len(earlier)) {
								t.Fatal("earlier owned transfer did not preserve exact byte bounds or no-overwrite mode")
							}
							if q.Get("method") == "precreate" {
								if revokeAfterPrecreate != nil {
									revoke := revokeAfterPrecreate
									revokeAfterPrecreate = nil
									revoke()
								}
								return deviceBatchResponse(`{"errno":0,"return_type":1,"uploadid":"owned-a-upload","block_list":[0]}`)
							}
							if !earlierStaged || earlierCreated || req.PostForm.Get("uploadid") != "owned-a-upload" {
								t.Fatal("earlier owned creation lacked exact uploaded bytes")
							}
							if tc.earlier == "copied" {
								if err := os.WriteFile(remoteOutput, stagedProviderBytes, 0600); err != nil {
									t.Fatal(err)
								}
							}
							earlierCreated = true
							if history {
								if err := os.WriteFile(remoteOutput, stagedProviderBytes, 0600); err != nil {
									t.Fatal(err)
								}
								if tc.earlier == "history-uncertain" {
									return nil, errors.New("original create reply lost")
								}
							}
							return deviceBatchResponse(fmt.Sprintf(`{"errno":0,"fs_id":78,"path":%q,"size":%d,"isdir":0}`, remote, len(earlier)))
						}
					case "upload":
						earlierCalls++
						if req.URL.Host != "d.pcs.baidu.com" || req.URL.Path != "/rest/2.0/pcs/superfile2" ||
							q.Get("path") != remote || q.Get("uploadid") != "owned-a-upload" || q.Get("partseq") != "0" {
							t.Fatal("unexpected owned earlier upload part")
						}
						multipart, err := req.MultipartReader()
						if err != nil {
							t.Fatal(err)
						}
						part, err := multipart.NextPart()
						if err != nil || part.FormName() != "file" {
							t.Fatal("owned multipart payload missing", err)
						}
						data, err := io.ReadAll(part)
						if err != nil || string(data) != earlier {
							t.Fatal("earlier owned bytes changed", err)
						}
						stagedProviderBytes = data
						earlierStaged = true
						return deviceBatchResponse(fmt.Sprintf(`{"errno":0,"md5":"%x"}`, md5.Sum(data)))
					}
				}
				if req.Method == http.MethodPost {
					writes++
					if !tc.seedLost || writes != 1 || visible != "" || req.URL.Path != "/rest/2.0/xpan/file" ||
						q.Get("method") != "precreate" || req.ParseForm() != nil || req.PostForm.Get("path") != folder+"/"+lostName ||
						req.PostForm.Get("rtype") != "0" {
						t.Fatalf("provider write escaped one synthetic seed attempt: count=%d method=%q", writes, q.Get("method"))
					}
					return nil, errors.New("owned precreate receipt deliberately unavailable")
				}
				if req.Method != http.MethodGet {
					t.Fatalf("unexpected synthetic method %q", req.Method)
				}
				switch req.URL.Path {
				case "/rest/2.0/xpan/nas":
					if q.Get("method") != "uinfo" {
						t.Fatal("unexpected account query")
					}
					return deviceBatchResponse(fmt.Sprintf(`{"errno":0,"uk":%d}`, accountUK))
				case "/rest/2.0/xpan/file":
					if q.Get("method") != "list" || q.Get("dir") != folder {
						t.Fatal("fixture read escaped the approved folder")
					}
					listCalls++
					rows := fmt.Sprintf(`{"fs_id":76,"path":%q,"server_filename":%q,"isdir":0,"size":%d}`, folder+"/"+incomingName, incomingName, len(incoming))
					if visible != "" && !droppedFromRoster {
						rows += fmt.Sprintf(`,{"fs_id":77,"path":%q,"server_filename":%q,"isdir":0,"size":%d}`, folder+"/"+lostName, lostName, len(visible))
					}
					if earlierCreated {
						rows += fmt.Sprintf(`,{"fs_id":78,"path":%q,"server_filename":%q,"isdir":0,"size":%d}`, folder+"/"+earlierName, earlierName, len(earlier))
					}
					return deviceBatchResponse(`{"errno":0,"list":[` + rows + `]}`)
				case "/rest/2.0/xpan/multimedia":
					if q.Get("method") != "filemetas" {
						t.Fatal("unexpected metadata query")
					}
					id, name, body := 76, incomingName, incoming
					switch q.Get("fsids") {
					case "[76]":
					case "[78]":
						if !earlierCreated {
							t.Fatal("earlier fixture object does not exist")
						}
						id, name, body = 78, earlierName, earlier
					case "[77]":
						if visible == "" {
							t.Fatal("attempted to read a nonvisible same name")
						}
						id, name, body = 77, lostName, visible
					default:
						t.Fatal("unexpected synthetic file ID")
					}
					return deviceBatchResponse(fmt.Sprintf(`{"errno":0,"list":[{"fs_id":%d,"path":%q,"filename":%q,"isdir":0,"size":%d,"md5":"%x","dlink":%q}]}`,
						id, folder+"/"+name, name, len(body), md5.Sum([]byte(body)), "https://d.pcs.baidu.com/file/"+name))
				case "/file/" + lostName:
					if visible == "" || req.URL.Host != "d.pcs.baidu.com" {
						t.Fatal("invalid same-name body request")
					}
					namesakeBodies++
					if switchAfterBody {
						accountUK = 762
					}
					if dropAfterBody {
						droppedFromRoster = true
					}
					return deviceBatchResponse(visible)
				case "/file/" + earlierName:
					if !earlierCreated || req.URL.Host != "d.pcs.baidu.com" {
						t.Fatal("invalid earlier file readback")
					}
					return deviceBatchResponse(earlier)
				case "/file/" + incomingName:
					if req.URL.Host != "d.pcs.baidu.com" {
						t.Fatal("invalid pending body request")
					}
					incomingBodies++
					if tc.earlier == "account-download" {
						accountUK = 762
					}
					return deviceBatchResponse(incoming)
				}
				t.Fatalf("unplanned synthetic provider endpoint %q", req.URL.Path)
				return nil, ErrProvider
			})
			connection := func(f baiduUploadFence) *BrowserConnection {
				upload := &baiduBrowserUpload{app: app, fence: f}
				if strings.HasSuffix(tc.name, "with host journal") {
					upload.fence = ownedBaiduJournalTransport(t, f, app, folder)
					upload.currentData = func() bool { return true } // exact reviewed application root fixture
				}
				return &BrowserConnection{provider: "baidu", folder: folder, clock: time.Now, baiduDirectoryApp: app,
					baiduUpload:   upload,
					openDirectory: func(context.Context, string) (*baiduDirectorySession, error) { panic("unexpected consent") }}
			}
			connect := func(f baiduUploadFence, grant string) (*BrowserConnection, func()) {
				t.Helper()
				reader, err := newBaiduApprovedCatalog("https://baidu-owned.invalid", folder, token, transport)
				if err != nil {
					t.Fatal(err)
				}
				ctx, cancel := context.WithCancel(context.Background())
				t.Cleanup(cancel)
				c := connection(f)
				c.lease = &browserLease{owner: owner, reader: reader, ctx: ctx, cancel: cancel, expires: time.Now().Add(time.Minute), baiduDirectoryGrant: grant}
				return c, cancel
			}
			ctx := context.Background()
			bind := func(c *BrowserConnection) *BaiduScheduledSource {
				t.Helper()
				source, err := c.BindBaiduScheduledUpload(owner, folder)
				if err != nil {
					t.Fatal(err)
				}
				account, err := source.PresetAccount(ctx)
				if err != nil {
					t.Fatal(err)
				}
				source, err = source.WithVerifiedPairAccount(account)
				if err != nil {
					t.Fatal(err)
				}
				return source
			}
			protected := false
			work := func() BaiduPairWork {
				localBody := local[lostName]
				localDigest := fmt.Sprintf("%x", sha256.Sum256([]byte(localBody)))
				roster := []BaiduPairLocal{{Name: lostName, SHA256: localDigest, Bytes: len(localBody), Protected: protected}}
				if existing, ok := local[earlierName]; ok {
					roster = append(roster, BaiduPairLocal{Name: earlierName, SHA256: fmt.Sprintf("%x", sha256.Sum256([]byte(existing))), Bytes: len(existing)})
				}
				if _, exists := local[incomingName]; exists {
					roster = append(roster, BaiduPairLocal{Name: incomingName, SHA256: fmt.Sprintf("%x", sha256.Sum256([]byte(incoming))), Bytes: len(incoming)})
				}
				return BaiduPairWork{Local: "owned-folder", Binding: "pinned-folder-revision", Roster: roster,
					Active: func() bool { return true }, Check: func(context.Context) error { return nil },
					ValidateImport: func(name string) bool { return name == incomingName },
					Read: func(_ context.Context, check BaiduPairLocal) ([]byte, error) {
						if check.Name == earlierName {
							if body, ok := local[earlierName]; ok && check.Bytes == len(body) && check.SHA256 == fmt.Sprintf("%x", sha256.Sum256([]byte(body))) {
								if copiedFiles != "" {
									exact, err := os.ReadFile(filepath.Join(copiedFiles, check.Name))
									if err != nil || !bytes.Equal(exact, []byte(body)) {
										return nil, ErrBaiduPairLocalRecordUnverified
									}
									return exact, nil
								}
								return []byte(body), nil
							}
							t.Fatal("verification did not bind exact earlier local bytes")
						}
						if check.Name != lostName || check.SHA256 != localDigest || check.Bytes != len(localBody) {
							t.Fatal("read did not bind original file bytes")
						}
						return []byte(local[lostName]), nil
					},
					Save: func(_ context.Context, data Download) (string, error) {
						if replay {
							t.Fatal("cold repeat attempted another local save")
						}
						if data.Entry.Name != incomingName || string(data.Data) != incoming || local[incomingName] != "" {
							t.Fatal("unexpected or repeated local import")
						}
						if copiedFiles != "" {
							path := filepath.Join(copiedFiles, incomingName)
							f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
							if err != nil {
								return "not-started", err
							}
							_, err = f.Write(data.Data)
							err = errors.Join(err, f.Sync(), f.Close())
							exact, readErr := os.ReadFile(path)
							if err != nil || readErr != nil || !bytes.Equal(exact, data.Data) {
								return "unknown", ErrIncomplete
							}
						}
						saved++
						local[incomingName] = string(data.Data)
						return "verified", nil
					}}
			}
			if history {
				pin := os.Getenv(replayPinKey)
				if !replay {
					pin, err = BaiduUploadJournalFingerprint(journal)
					if err != nil {
						t.Fatal(err)
					}
				}
				open := func() baiduUploadFence {
					t.Helper()
					f, err := openBaiduUploadFence(journal, identity, pin)
					if err != nil {
						t.Fatal(err)
					}
					return f
				}
				grant := strings.Repeat("a", 43)
				if replay {
					grant = strings.Repeat("d", 43)
				}
				f := open()
				if replay {
					defer f.(*pinnedBaiduFence).root.Close()
				}
				c, _ := connect(f, grant)
				source := bind(c)
				visible = original
				local[earlierName] = earlier
				file := BaiduFileDigest{Name: earlierName, Size: len(earlier), SHA256: fmt.Sprintf("%x", sha256.Sum256([]byte(earlier)))}
				scope := [32]byte{3}
				expected := source.writeAccount
				if replay {
					expected = os.Getenv(replayAccountKey)
				}
				origin := func(ctx context.Context, dir, account string, want BaiduFileDigest) ([32]byte, error) {
					if ctx.Err() != nil || dir != folder || account != expected || want != file {
						return [32]byte{}, ErrScope
					}
					return scope, nil
				}
				if replay {
					body, err := os.ReadFile(remoteOutput)
					if err != nil || string(body) != earlier {
						t.Fatal("fixture has not retained the same remote bytes")
					}
					earlierCreated = true
					read := func(grant string) string {
						t.Helper()
						id, err := c.BaiduPairHistory(ctx, owner, grant, file, origin, func() bool { return true })
						if err != nil && id != "" {
							t.Fatal("ambiguous read returned an ID")
						}
						return id
					}
					if read(strings.Repeat("a", 43)) != "" {
						t.Fatal("old grant selected a receipt")
					}
					scope[0]++
					if read(grant) != "" {
						t.Fatal("another plan or source inherited history")
					}
					scope[0]--
					accountUK++
					if read(grant) != "" {
						t.Fatal("another account inherited history")
					}
					accountUK--
					want := "78"
					if tc.earlier == "history-uncertain" {
						want = ""
					}
					if read(grant) != want || read(grant) != want || earlierCalls != 0 || writes != 0 || listCalls != 0 || saved != 0 {
						t.Fatal("recovery replayed a transfer or confused content with a receipt")
					}
					fmt.Println("BAIDU_ORIGINAL_HISTORY")
					return
				}
				out, runErr := source.RunSavedBaiduPair(ctx, work(), strings.Repeat("b", 48), 1, origin)
				if tc.earlier == "history-confirmed" {
					if runErr != nil || out.Uploaded != 1 || out.Stopped {
						t.Fatal("stored response not settled before return", runErr)
					}
				} else if runErr == nil || !out.Stopped || out.Uploaded != 0 || out.CheckUpload != file {
					t.Fatal("lost provider response was reported as stored")
				}
				if earlierCalls != 3 || writes != 0 || !earlierCreated {
					t.Fatal("expected one original provider write")
				}
				source.Revoke()
				if err := f.(*pinnedBaiduFence).root.Close(); err != nil {
					t.Fatal(err)
				}
				snapshot := func() map[string]string {
					files, err := os.ReadDir(journal)
					if err != nil {
						t.Fatal(err)
					}
					got := map[string]string{}
					for _, entry := range files {
						b, err := os.ReadFile(filepath.Join(journal, entry.Name()))
						if err != nil {
							t.Fatal(err)
						}
						got[entry.Name()] = string(b)
					}
					return got
				}
				before := snapshot()
				clone := filepath.Join(root, "clone")
				if err := os.Mkdir(clone, 0700); err != nil {
					t.Fatal(err)
				}
				for name, b := range before {
					if err := os.WriteFile(filepath.Join(clone, name), []byte(b), 0600); err != nil {
						t.Fatal(err)
					}
				}
				if _, err := openBaiduUploadFence(clone, identity, pin); err == nil {
					t.Fatal("copied journal accepted")
				}
				exe, err := os.Executable()
				if err != nil {
					t.Fatal(err)
				}
				child, cancel := context.WithTimeout(t.Context(), 15*time.Second)
				defer cancel()
				command := exec.CommandContext(child, exe, "-test.count=1", "-test.run=^TestBaiduColdPairSettlementRequiresExactBytes$/^"+tc.name+"$")
				command.Env = []string{replayRootKey + "=" + root, replayAccountKey + "=" + expected, replayPinKey + "=" + pin}
				log, err := command.CombinedOutput()
				if err != nil || !bytes.Contains(log, []byte("BAIDU_ORIGINAL_HISTORY")) || !maps.Equal(before, snapshot()) {
					t.Fatalf("historical lookup changed journal or failed: %v %s", err, log)
				}
				return
			}
			if replay {
				copiedFiles = filepath.Join(root, "cold-data")
				for name, want := range map[string]string{lostName: original, earlierName: earlier, incomingName: incoming} {
					body, err := os.ReadFile(filepath.Join(copiedFiles, name))
					if err != nil || string(body) != want {
						t.Fatalf("committed local fixture %s missing or changed: %v", name, err)
					}
					local[name] = string(body)
				}
				outbound, err := os.ReadFile(remoteOutput)
				if err != nil || string(outbound) != earlier {
					t.Fatal("committed provider fixture missing", err)
				}
				earlierCreated = true // Project only the independently reopened fixture bytes into the roster.
				visible = tc.remote
				fence := reopenFence()
				empty := connection(fence)
				if st := empty.Status(owner); !st.Available || !st.Directory || !st.BaiduScheduleUpload || st.Folder != folder ||
					st.Connected || st.Authorized || st.BaiduUpload || st.BaiduGrantID != "" {
					t.Fatal("cold configured profile unavailable or inherited authorization")
				}
				beforeBind := listCalls
				if s, err := empty.BindBaiduScheduledUpload(owner, folder); !errors.Is(err, ErrScope) || s != nil || listCalls != beforeBind {
					t.Fatal("cold configured profile did not refuse an absent grant")
				}
				childGrant := strings.Repeat("d", 43)
				c, _ := connect(fence, childGrant)
				if st := c.Status(owner); !st.Available || !st.Directory || !st.BaiduScheduleUpload || st.Folder != folder ||
					!st.Connected || !st.Authorized || !st.BaiduUpload || st.BaiduGrantID != childGrant {
					t.Fatal("fresh authorization did not open the same configured profile")
				}
				source, err := c.BindBaiduScheduledUpload(owner, folder)
				if err == nil {
					source, err = source.WithVerifiedPairAccount(os.Getenv(replayAccountKey))
				}
				if err != nil {
					t.Fatal(err)
				}
				out, err := source.RunPair(ctx, work())
				if err != nil || out.Stopped || out.Uploaded != 0 || out.Imported != 0 || listCalls == 0 ||
					writes != 0 || earlierCalls != 0 || incomingBodies != 0 || saved != 0 {
					t.Fatalf("post-commit cold process repeated transfer: %+v err=%v", out, err)
				}
				fmt.Println("BAIDU_COLD_REPEAT_NO_TRANSFER")
				return
			}
			if tc.seedLost {
				prior := reopenFence()
				before, closeBefore := connect(prior, strings.Repeat("a", 43))
				if tc.earlier == "outbound" {
					seed, err := bind(before).UploadMissing(ctx, []BaiduCompareFile{{Name: lostName, Data: []byte(original)}},
						func() bool { return true }, func(context.Context) error { return nil })
					if !errors.Is(err, ErrBaiduScheduledWrite) || seed.Added != 0 || seed.CheckName != lostName || writes != 1 {
						t.Fatalf("missing one-way lost receipt: %+v, %v", seed, err)
					}
				} else {
					seed, err := bind(before).RunPair(ctx, work())
					if !errors.Is(err, ErrBaiduUploadUncertain) || !seed.Stopped || seed.CheckUpload != proof ||
						!slices.Equal(seed.Steps, []baiduPairStep{{lostName, "upload", "unknown"}, {incomingName, "import", "not-started"}}) ||
						writes != 1 || saved != 0 || incomingBodies != 0 {
						t.Fatalf("real scheduled seed did not persist a lost upload and stop before pending import: %+v, %v", seed, err)
					}
				}
				closeBefore()
				if err := prior.(*baiduFileFence).root.Close(); err != nil {
					t.Fatal(err)
				}
			}

			var savedAccount, originalFiles string
			if tc.earlier == "copied" {
				prior := reopenFence()
				originalSession, cancelOriginal := connect(prior, strings.Repeat("a", 43))
				initial := bind(originalSession)
				savedAccount, err = initial.PresetAccount(ctx)
				if err != nil {
					t.Fatal(err)
				}
				cancelOriginal()
				if initial.Active() || prior.(*baiduFileFence).root.Close() != nil {
					t.Fatal("original grant or journal was not shut down")
				}
				originalFiles, copiedFiles = filepath.Join(root, "original-data"), filepath.Join(root, "cold-data")
				for _, role := range []string{originalFiles, copiedFiles} {
					if err := os.Mkdir(role, 0700); err != nil {
						t.Fatal(err)
					}
				}
				for name, body := range map[string]string{lostName: original, earlierName: earlier} {
					src, dst := filepath.Join(originalFiles, name), filepath.Join(copiedFiles, name)
					if err := os.WriteFile(src, []byte(body), 0600); err != nil {
						t.Fatal(err)
					}
					readBack, err := os.ReadFile(src)
					if err != nil || os.WriteFile(dst, readBack, 0600) != nil {
						t.Fatal("copy of exact original fixture failed", err)
					}
					a, e1 := os.Stat(src)
					b, e2 := os.Stat(dst)
					if e1 != nil || e2 != nil || os.SameFile(a, b) {
						t.Fatal("cold file is not an independent inode")
					}
				}
			}

			attempt := filepath.Join(journal, baiduAttemptEntry(app, folder, lostName))
			var retained []byte
			if tc.journalEdge != "" {
				if tc.journalEdge == "malformed" {
					// Real old file, same length/mode and original root; only
					// the version prefix becomes invalid before cold reopen.
					malformed := fmt.Sprintf("x1 %d %s\n", len(original), digest)
					if err := os.WriteFile(attempt, []byte(malformed), 0600); err != nil {
						t.Fatal(err)
					}
				} else {
					local[lostName] = changed
				}
				var err error
				retained, err = os.ReadFile(attempt)
				if err != nil {
					t.Fatal(err)
				}
			}
			fence := reopenFence()
			if !fence.bound() {
				t.Fatal("fixture did not reopen the same trusted journal")
			}
			if want := tc.seedLost && tc.journalEdge != "malformed"; fence.priorExactBaidu(app, folder, lostName, digest, len(original)) != want {
				t.Fatalf("cold exact original reservation did not match fixture state, wanted=%v", want)
			}
			grant := strings.Repeat("b", 43)
			if tc.earlier == "copied" {
				accountUK = 762
			}
			c, _ := connect(fence, grant)
			var source *BaiduScheduledSource
			if tc.earlier != "copied" {
				source = bind(c)
			} else {
				source, err = c.BindBaiduScheduledUpload(owner, folder)
				if err == nil {
					source, err = source.WithVerifiedPairAccount(savedAccount)
				}
				if err != nil {
					t.Fatal(err)
				}
				local[earlierName] = earlier
				// A new authorization with the same folder text but a different
				// account must be refused before roster/body or any mutation.
				if out, err := source.RunPair(ctx, work()); !errors.Is(err, ErrBaiduPairAccountChanged) ||
					out.Uploaded != 0 || out.Imported != 0 || listCalls != 0 || writes != 0 ||
					earlierCalls != 0 || incomingBodies != 0 || saved != 0 {
					t.Fatalf("wrong fresh account reached transfer work: %+v %v", out, err)
				}
				if _, err := os.Stat(filepath.Join(copiedFiles, incomingName)); !os.IsNotExist(err) {
					t.Fatal("wrong-account attempt created a local file")
				}
				// Explicitly withdraw that connection before accepting a new
				// matching grant; do not retry or change the saved binding.
				source.Revoke()
				accountUK = 761
				matching, _ := connect(fence, strings.Repeat("c", 43))
				source = bind(matching)
				readBack, err := source.PresetAccount(ctx)
				if err != nil || readBack != savedAccount {
					t.Fatal("new matching grant did not match the saved account")
				}
			}
			wantWrites := writes
			visible = tc.remote
			if tc.earlier == "outbound" {
				dropAfterBody = tc.wantDrift
				files := []BaiduCompareFile{{Name: earlierName, Data: []byte(earlier)}, {Name: lostName, Data: []byte(local[lostName])}}
				if tc.seedLost {
					retained, err = os.ReadFile(attempt)
					if err != nil {
						t.Fatal(err)
					}
				}
				out, err := source.UploadMissing(ctx, files, func() bool { return true }, func(context.Context) error { return nil })
				if tc.seedLost {
					if after, readErr := os.ReadFile(attempt); readErr != nil || !bytes.Equal(after, retained) {
						t.Fatal("verification changed the old attempt")
					}
				}
				if writes != wantWrites || saved != 0 || incomingBodies != 0 || !source.Active() {
					t.Fatal("replayed the prior write, imported files or revoked the original fresh grant")
				}
				if !tc.wantStopped {
					wantBodies := 0
					if tc.seedLost {
						wantBodies = 1
					}
					if err != nil || out.Added != 1 || out.Kept != 1 || out.CheckName != "" ||
						earlierCalls != 3 || !earlierCreated || namesakeBodies != wantBodies {
						t.Fatalf("unexpected new transfer or unnecessary namesake read: %+v err=%v reads=%d", out, err, namesakeBodies)
					}
					return
				}
				wantErr, wantName := ErrBaiduScheduledPrior, lostName
				if tc.journalEdge != "" {
					wantErr, wantName = ErrBaiduScheduledWrite, ""
				} else if tc.wantDrift {
					wantErr, wantName = ErrBaiduRosterChanged, ""
				}
				if !errors.Is(err, wantErr) || out.CheckName != wantName || out.Added != 0 || earlierCalls != 0 || earlierCreated ||
					earlierStaged || droppedFromRoster != tc.wantDrift {
					t.Fatalf("outbound advanced before reconciling the complete journal: %+v err=%v calls=%d", out, err, earlierCalls)
				}
				if _, err := os.Stat(filepath.Join(journal, baiduAttemptEntry(app, folder, earlierName))); !os.IsNotExist(err) {
					t.Fatal("new upload was already reserved")
				}
				return
			}
			if tc.earlier != "" {
				local[earlierName] = earlier
				protected = tc.earlier == "protected"
				if tc.earlier == "revoked-precreate" {
					revokeAfterPrecreate = source.Revoke
				}
				if tc.earlier == "account-precreate" || tc.earlier == "single-precreate" {
					revokeAfterPrecreate = func() { accountUK = 762 }
				}
				if tc.earlier == "single-precreate" {
					input := []BaiduCompareFile{{Name: earlierName, Data: []byte(earlier)}}
					out, err := source.UploadMissing(ctx, input, func() bool { return true }, func(context.Context) error { return nil })
					if !errors.Is(err, ErrBaiduScheduledWrite) || out.Added != 0 || out.CheckName != earlierName ||
						accountUK != 762 || !source.Active() || earlierCalls != 1 || earlierStaged || earlierCreated || writes != wantWrites {
						t.Fatalf("scheduled upload continued after account change: %+v %v calls=%d", out, err, earlierCalls)
					}
					return
				}
				out, err := source.RunPair(ctx, work())
				earlierProof := fmt.Sprintf("%x", sha256.Sum256([]byte(earlier)))
				durableEarlier := fence.priorExactBaidu(app, folder, earlierName, earlierProof, len(earlier))
				if tc.earlier == "account-download" {
					wantSteps := []baiduPairStep{{earlierName, "upload", "verified"}, {incomingName, "import", "not-started"}}
					if !errors.Is(err, ErrBaiduPairAccountChanged) || !source.Active() || !out.Stopped || out.Uploaded != 1 ||
						out.Imported != 0 || !slices.Equal(out.Steps, wantSteps) || !earlierCreated || earlierCalls != 3 ||
						incomingBodies != 1 || saved != 0 || local[incomingName] != "" || writes != wantWrites {
						t.Fatalf("changed account reached local save or lost earlier receipt: %+v %v saved=%d", out, err, saved)
					}
					return
				}
				if tc.earlier == "revoked-precreate" || tc.earlier == "account-precreate" {
					wantProof := BaiduFileDigest{Name: earlierName, SHA256: earlierProof, Size: len(earlier)}
					wantSteps := []baiduPairStep{
						{earlierName, "upload", "unknown"},
						{incomingName, "import", "not-started"},
					}
					verifyStopped := func(view BaiduPairView) {
						t.Helper()
						if !view.Stopped || view.Uploaded != 0 || view.Imported != 0 ||
							view.CheckUpload != wantProof || !slices.Equal(view.Steps, wantSteps) ||
							earlierCalls != 1 || earlierStaged || earlierCreated || incomingBodies != 0 || saved != 0 || writes != wantWrites {
							t.Fatalf("retired consent started another transfer or lost its unsettled record: %+v", view)
						}
					}
					if !errors.Is(err, ErrBaiduUploadUncertain) || source.Active() != (tc.earlier == "account-precreate") || !durableEarlier {
						t.Fatalf("in-flight mutation lost its conservative durable fence: %+v %v", out, err)
					}
					verifyStopped(out)
					freshFence := reopenFence()
					if !freshFence.priorExactBaidu(app, folder, earlierName, earlierProof, len(earlier)) {
						t.Fatal("reopening original journal lost the exact attempt")
					}
					accountUK = 761
					fresh, _ := connect(freshFence, strings.Repeat("c", 43))
					after, runErr := bind(fresh).RunPair(ctx, work())
					if !errors.Is(runErr, ErrBaiduScheduledWrite) {
						t.Fatal("fresh matching grant did not honor the uncertain write fence", runErr)
					}
					verifyStopped(after)
					return
				}
				if tc.earlier == "fenced" {
					if !errors.Is(err, ErrBaiduScheduledWrite) || !out.Stopped || out.CheckUpload != proof ||
						earlierCalls != 0 || earlierCreated || durableEarlier || out.Uploaded != 0 || out.Imported != 0 || saved != 0 || incomingBodies != 0 ||
						writes != wantWrites {
						t.Fatalf("BAIDU_COLD_EARLIER_TRANSFER: earlierCalls=%d created=%t journal=%t uploaded=%d imported=%d originalProof=%t",
							earlierCalls, earlierCreated, durableEarlier, out.Uploaded, out.Imported, out.CheckUpload == proof)
					}
					wantSteps := []baiduPairStep{
						{lostName, "upload", "unknown"},
						{earlierName, "upload", "not-started"},
						{incomingName, "import", "not-started"},
					}
					if !slices.Equal(out.Steps, wantSteps) || !fence.priorExactBaidu(app, folder, lostName, digest, len(original)) {
						t.Fatalf("expected one original unknown receipt, retained proof, and distinct pending transfers: %+v", out.Steps)
					}
					return
				}
				if err != nil || out.Stopped || earlierCalls != 3 || !earlierCreated || !durableEarlier ||
					out.Uploaded != 1 || out.Imported != 1 || saved != 1 || local[incomingName] != incoming || writes != wantWrites {
					t.Fatalf("ordinary earlier local file did not complete exact owned create and pending import: %+v %v", out, err)
				}
				if tc.earlier == "copied" {
					again, err := source.RunPair(ctx, work())
					if err != nil || again.Stopped || again.Imported != 0 || again.Uploaded != 0 || earlierCalls != 3 ||
						incomingBodies != 1 || saved != 1 {
						t.Fatalf("new operator round replayed a cold transfer: %+v %v", again, err)
					}
					type entrySnapshot struct {
						mode os.FileMode
						data string
					}
					snapshot := func() map[string]entrySnapshot {
						t.Helper()
						entries := map[string]entrySnapshot{}
						err := filepath.WalkDir(root, func(path string, entry os.DirEntry, err error) error {
							if err != nil {
								return err
							}
							rel, err := filepath.Rel(root, path)
							if err != nil {
								return err
							}
							info, err := entry.Info()
							if err != nil {
								return err
							}
							item := entrySnapshot{mode: info.Mode()}
							if !entry.IsDir() {
								if !info.Mode().IsRegular() {
									return fmt.Errorf("unexpected fixture entry type: %s", rel)
								}
								data, err := os.ReadFile(path)
								if err != nil {
									return err
								}
								item.data = string(data)
							}
							entries[rel] = item
							return nil
						})
						if err != nil {
							t.Fatal(err)
						}
						return entries
					}
					source.Revoke()
					if source.Active() {
						t.Fatal("parent source remained active before child launch")
					}
					if err := fence.(*baiduFileFence).root.Close(); err != nil {
						t.Fatal(err)
					}
					before := snapshot()
					binary, err := os.Executable()
					if err != nil {
						t.Fatal(err)
					}
					childCtx, stop := context.WithTimeout(t.Context(), 15*time.Second)
					defer stop()
					command := exec.CommandContext(childCtx, binary, "-test.count=1",
						"-test.run=^TestBaiduColdPairSettlementRequiresExactBytes$/^"+strings.ReplaceAll(tc.name, " ", "_")+"$")
					command.Env = []string{replayRootKey + "=" + root, replayAccountKey + "=" + savedAccount}
					if log, err := command.CombinedOutput(); err != nil || !bytes.Contains(log, []byte("BAIDU_COLD_REPEAT_NO_TRANSFER")) {
						t.Fatalf("post-commit restart failed: %v\n%s", err, log)
					}
					if command.ProcessState.Pid() == os.Getpid() || !maps.Equal(before, snapshot()) {
						t.Fatal("post-commit process was not independent or changed committed bytes")
					}
					for name, want := range map[string]string{lostName: original, earlierName: earlier, incomingName: incoming} {
						got, err := os.ReadFile(filepath.Join(copiedFiles, name))
						if err != nil || string(got) != want {
							t.Fatal("cold copy bytes changed", name)
						}
						original, err := os.ReadFile(filepath.Join(originalFiles, name))
						if (name == incomingName && !os.IsNotExist(err)) ||
							(name != incomingName && (err != nil || string(original) != want)) {
							t.Fatal("cold transfer touched the original media", name)
						}
					}
				}
				return
			}
			if tc.journalEdge != "" {
				snapshotLocal := local[lostName]
				out, err := source.RunPair(ctx, work()) // New explicit action after cold reopen.
				onDisk, readErr := os.ReadFile(attempt)
				if readErr != nil || !slices.Equal(onDisk, retained) || local[lostName] != snapshotLocal {
					t.Fatal("checking an unresolved journal edge modified existing local data or journal")
				}
				if !errors.Is(err, ErrBaiduPairLocalRecordUnverified) || out.CheckUpload != (BaiduFileDigest{}) || writes != wantWrites ||
					saved != 0 || incomingBodies != 0 || namesakeBodies != 0 || local[incomingName] != "" {
					t.Fatalf("BAIDU_COLD_PAIR_JOURNAL_EDGE: edge=%s completed=%t proof=%t providerWrites=%d pendingImportExact=%t namesakeBodyReads=%d",
						tc.journalEdge, err == nil, out.CheckUpload != (BaiduFileDigest{}), writes, local[incomingName] == incoming, namesakeBodies)
				}
				return
			}
			account, err := source.PresetAccount(ctx)
			if err != nil {
				t.Fatal(err)
			}
			verdict, err := c.VerifyBaiduFiles(ctx, owner, grant, []BaiduFileDigest{proof}, func() bool { return true },
				func(f, a string) bool { return f == folder && a == account })
			if err != nil || !slices.Equal(verdict, []string{tc.comparison}) || writes != wantWrites || saved != 0 || incomingBodies != 0 {
				t.Fatalf("read-only comparison did not preserve stopped state: verdict=%v err=%v writes=%d imported=%d", verdict, err, writes, saved)
			}
			if tc.wantStopped && tc.comparison == "conflict" {
				t.Run("account changes during prior body", func(t *testing.T) {
					before := namesakeBodies
					switchAfterBody = true
					defer func() { switchAfterBody, accountUK = false, 761 }()
					// The file has the same name and length, but the
					// result must not be attributed to the pinned account.
					out, err := source.RunPair(ctx, work())
					if namesakeBodies != before+1 || accountUK != 762 || !errors.Is(err, ErrBaiduPairAccountChanged) ||
						out.CheckUpload != (BaiduFileDigest{}) || len(out.Steps) != 0 || out.Uploaded != 0 || out.Imported != 0 ||
						writes != wantWrites || saved != 0 || incomingBodies != 0 || local[lostName] != original ||
						!fence.priorExactBaidu(app, folder, lostName, digest, len(original)) {
						t.Fatalf("account drift published stale recovery or altered the reservation: %+v err=%v", out, err)
					}
				})
			}
			dropAfterBody = tc.wantDrift
			out, err := source.RunPair(ctx, work()) // Separate explicit operator action.
			if tc.wantDrift {
				if !droppedFromRoster || !errors.Is(err, ErrBaiduRosterChanged) || writes != wantWrites || saved != 0 || incomingBodies != 0 {
					t.Fatalf("fresh exact body no longer in roster must stop without importing: dropped=%t result=%+v err=%v", droppedFromRoster, out, err)
				}
				return
			}
			if tc.wantStopped {
				if !out.Stopped || out.CheckUpload != proof || err == nil || writes != wantWrites || saved != 0 || incomingBodies != 0 {
					t.Fatalf("BAIDU_COLD_PAIR_WRONG_BYTES: stopped=%t uploaded=%d imported=%d providerWrites=%d pendingImportExact=%t",
						out.Stopped, out.Uploaded, out.Imported, writes, local[incomingName] == incoming)
				}
				return
			}
			if err != nil || out.Stopped || out.Imported != 1 || out.Uploaded != 0 || writes != wantWrites ||
				saved != 1 || local[incomingName] != incoming || local[lostName] != original || visible != tc.remote {
				t.Fatalf("independent import did not complete exactly once without overwriting namesake: %+v, %v", out, err)
			}
			again, err := source.RunPair(ctx, work())
			if err != nil || again.Stopped || again.Imported != 0 || again.Uploaded != 0 || writes != wantWrites || saved != 1 {
				t.Fatalf("second explicit round repeated mutation: %+v, %v", again, err)
			}
		})
	}
}
