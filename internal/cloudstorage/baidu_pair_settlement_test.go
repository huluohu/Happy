//go:build linux || darwin

package cloudstorage

import (
	"context"
	"crypto/md5"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

func TestBaiduColdPairSettlementRequiresExactBytes(t *testing.T) {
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
		{"wrong same-name bytes", changed, "conflict", true, true, false, "", ""},
		{"exact remote bytes", original, "equal", true, false, false, "", ""},
		{"ordinary namesake without reservation", changed, "conflict", false, false, false, "", ""},
		{"exact namesake disappears from the fresh roster", original, "equal", true, false, true, "", ""},
		{"cold journal contains malformed attempt", original, "", true, false, false, "malformed", ""},
		{"cold journal has prior same name but local bytes changed", original, "", true, false, false, "different-local", ""},
		{"cold absent original must fence a newly earlier local upload", "", "", true, false, false, "", "fenced"},
		{"earlier local upload without prior uncertainty can proceed", original, "", false, false, false, "", "normal"},
		{"protected remote-absent old name is not a pending upload", "", "", true, false, false, "", "protected"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			root, err := filepath.EvalSymlinks(t.TempDir())
			if err != nil {
				t.Fatal(err)
			}
			journal := filepath.Join(root, "journal")
			if err := os.Mkdir(journal, 0700); err != nil {
				t.Fatal(err)
			}
			identity := strings.Repeat("f", 64)
			if err := os.WriteFile(filepath.Join(journal, "baidu-journal.identity"), []byte(identity+"\n"), 0600); err != nil {
				t.Fatal(err)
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
			var earlierCalls int
			var earlierStaged, earlierCreated bool
			visible := ""
			var dropAfterBody, droppedFromRoster bool
			local := map[string]string{lostName: original}
			transport := verifyGrantFixtureTransport(func(req *http.Request) (*http.Response, error) {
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
								return deviceBatchResponse(`{"errno":0,"return_type":1,"uploadid":"owned-a-upload","block_list":[0]}`)
							}
							if !earlierStaged || earlierCreated || req.PostForm.Get("uploadid") != "owned-a-upload" {
								t.Fatal("earlier owned creation lacked exact uploaded bytes")
							}
							earlierCreated = true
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
					return deviceBatchResponse(`{"errno":0,"uk":761}`)
				case "/rest/2.0/xpan/file":
					if q.Get("method") != "list" || q.Get("dir") != folder {
						t.Fatal("fixture read escaped the approved folder")
					}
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
					return deviceBatchResponse(incoming)
				}
				t.Fatalf("unplanned synthetic provider endpoint %q", req.URL.Path)
				return nil, ErrProvider
			})
			connect := func(f baiduUploadFence, grant string) (*BrowserConnection, func()) {
				t.Helper()
				reader, err := newBaiduApprovedCatalog("https://baidu-owned.invalid", folder, token, transport)
				if err != nil {
					t.Fatal(err)
				}
				ctx, cancel := context.WithCancel(context.Background())
				t.Cleanup(cancel)
				c := &BrowserConnection{provider: "baidu", folder: folder, clock: time.Now, baiduDirectoryApp: app,
					baiduUpload:   &baiduBrowserUpload{app: app, fence: f},
					openDirectory: func(context.Context, string) (*baiduDirectorySession, error) { panic("unexpected consent") }}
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
						if data.Entry.Name != incomingName || string(data.Data) != incoming || local[incomingName] != "" {
							t.Fatal("unexpected or repeated local import")
						}
						saved++
						local[incomingName] = string(data.Data)
						return "verified", nil
					}}
			}
			if tc.seedLost {
				prior := reopenFence()
				before, closeBefore := connect(prior, strings.Repeat("a", 43))
				seed, err := bind(before).RunPair(ctx, work())
				if !errors.Is(err, ErrBaiduUploadUncertain) || !seed.Stopped || seed.CheckUpload != proof ||
					!slices.Equal(seed.Steps, []baiduPairStep{{lostName, "upload", "unknown"}, {incomingName, "import", "not-started"}}) ||
					writes != 1 || saved != 0 || incomingBodies != 0 {
					t.Fatalf("real scheduled seed did not persist a lost upload and stop before pending import: %+v, %v", seed, err)
				}
				closeBefore()
				if err := prior.(*baiduFileFence).root.Close(); err != nil {
					t.Fatal(err)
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
			c, _ := connect(fence, grant)
			source := bind(c)
			wantWrites := writes
			visible = tc.remote
			if tc.earlier != "" {
				local[earlierName] = earlier
				protected = tc.earlier == "protected"
				out, err := source.RunPair(ctx, work())
				earlierProof := fmt.Sprintf("%x", sha256.Sum256([]byte(earlier)))
				durableEarlier := fence.priorExactBaidu(app, folder, earlierName, earlierProof, len(earlier))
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
