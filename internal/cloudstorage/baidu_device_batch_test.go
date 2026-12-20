package cloudstorage

import (
	"context"
	"crypto/md5"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"path"
	"slices"
	"strings"
	"testing"
	"time"
)

type deviceBaiduBatchTransport func(*http.Request) (*http.Response, error)

func (f deviceBaiduBatchTransport) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

type deviceBaiduBatchFence struct{ names []string }

func (*deviceBaiduBatchFence) bound() bool { return true }
func (f *deviceBaiduBatchFence) priorExactBaidu(_, _, name, _ string, _ int) bool {
	return slices.Contains(f.names, name)
}
func (f *deviceBaiduBatchFence) lookupPriorBaidu(_, _, name, _ string, _ int) baiduPriorAttempt {
	if slices.Contains(f.names, name) {
		return baiduPriorExact
	}
	return baiduPriorAbsent
}
func (f *deviceBaiduBatchFence) reserveBaidu(_, _, name, _ string, _ int) error {
	if slices.Contains(f.names, name) {
		return ErrBaiduUploadReserved
	}
	f.names = append(f.names, name)
	return nil
}

func ownedDeviceBatch(t *testing.T, tr deviceBaiduBatchTransport) (*BrowserConnection, *deviceBaiduBatchFence) {
	t.Helper()
	reader, err := newBaiduApprovedCatalog("https://device-fixture.invalid", "/approved", "fixture-token", tr)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	f := new(deviceBaiduBatchFence)
	c := &BrowserConnection{provider: "baidu", folder: "/approved", clock: time.Now,
		baiduUpload:   &baiduBrowserUpload{app: "fixture-app", fence: f},
		openDirectory: func(context.Context, string) (*baiduDirectorySession, error) { panic("unexpected consent") }}
	c.lease = &browserLease{owner: "owner", reader: reader, ctx: ctx, cancel: cancel, expires: time.Now().Add(time.Minute)}
	return c, f
}

func deviceBatchItem(name, data string) BaiduDeviceBatchItem {
	return BaiduDeviceBatchItem{Name: name, SHA256: fmt.Sprintf("%x", sha256.Sum256([]byte(data))), Size: len(data)}
}

func deviceBatchResponse(body string) (*http.Response, error) {
	return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(strings.NewReader(body)), ContentLength: int64(len(body))}, nil
}

func TestBaiduDeviceBatchValidatesWholeBodyBeforeAnyEffects(t *testing.T) {
	c, f := ownedDeviceBatch(t, func(*http.Request) (*http.Response, error) {
		t.Fatal("invalid/replayed operation reached controlled provider")
		return nil, ErrProvider
	})
	items := []BaiduDeviceBatchItem{deviceBatchItem("a.txt", "one"), deviceBatchItem("b.txt", "two")}
	review, err := c.PrepareBaiduDeviceBatch("owner", items)
	if err != nil || review.Folder != "/approved" || !slices.Equal(review.Items, items) {
		t.Fatalf("review = %+v, %v", review, err)
	}
	review.Items[0].Name = "substituted.txt"
	items[0].Name = "also-substituted.txt"
	ctx := context.Background()
	approve := func(context.Context) error { return nil }
	if _, err = c.CommitBaiduDeviceBatch(ctx, "other", review.Review, []byte("onetwo"), approve); !errors.Is(err, ErrScope) {
		t.Fatalf("wrong owner = %v", err)
	}
	if _, err = c.CommitBaiduDeviceBatch(ctx, "owner", review.Review, []byte("oneBAD"), approve); !errors.Is(err, ErrInvalid) {
		t.Fatalf("changed tail = %v", err)
	}
	if _, err = c.CommitBaiduDeviceBatch(ctx, "owner", review.Review, []byte("onetwo"), approve); !errors.Is(err, ErrScope) {
		t.Fatalf("replay = %v", err)
	}
	if len(f.names) != 0 {
		t.Fatalf("invalid batch touched journal: %v", f.names)
	}
	alias := []BaiduDeviceBatchItem{deviceBatchItem("a.txt", "one"), deviceBatchItem("A.txt", "two")}
	if _, err := c.PrepareBaiduDeviceBatch("owner", alias); !errors.Is(err, ErrInvalid) {
		t.Fatalf("case alias = %v", err)
	}
}

func TestBaiduDeviceBatchVerifiedPartialStopsOnLostCreate(t *testing.T) {
	t.Run("direct-journal", func(t *testing.T) { exerciseDeviceBatchLostCreate(t, false) })
	t.Run("host-journal", func(t *testing.T) { exerciseDeviceBatchLostCreate(t, true) })
}

func exerciseDeviceBatchLostCreate(t *testing.T, host bool) {
	var calls []string
	var names = []string{"kept.txt"}
	data := map[string]string{"kept.txt": "remote"}
	ids := map[string]int{"kept.txt": 17}
	staged := map[string]string{}
	c, f := ownedDeviceBatch(t, func(r *http.Request) (*http.Response, error) {
		q := r.URL.Query()
		method := q.Get("method")
		switch method {
		case "list":
			calls = append(calls, "list")
			if r.Method != "GET" || q.Get("dir") != "/approved" {
				t.Fatal("unexpected list")
			}
			type entry struct {
				ID   int    `json:"fs_id"`
				Path string `json:"path"`
				Name string `json:"server_filename"`
				Type int    `json:"isdir"`
				Size int    `json:"size"`
			}
			rows := make([]entry, 0, len(names))
			for _, name := range names {
				rows = append(rows, entry{ids[name], "/approved/" + name, name, 0, len(data[name])})
			}
			b, _ := json.Marshal(map[string]any{"errno": 0, "list": rows})
			return deviceBatchResponse(string(b))
		case "precreate", "create":
			if r.Method != "POST" || r.ParseForm() != nil || r.PostForm.Get("rtype") != "0" {
				t.Fatal("write was not exact no-rename mode")
			}
			name := path.Base(r.PostForm.Get("path"))
			calls = append(calls, method+":"+name)
			if r.PostForm.Get("path") != "/approved/"+name || name == "kept.txt" || name == "never.txt" {
				t.Fatal("wrote an unplanned fixture name")
			}
			if method == "precreate" {
				return deviceBatchResponse("{\"errno\":0,\"return_type\":1,\"uploadid\":\"fixture-upload\",\"block_list\":[0]}")
			}
			if staged[name] == "" || r.PostForm.Get("uploadid") != "fixture-upload" {
				t.Fatal("create lacked previously uploaded bytes")
			}
			names = append(names, name)
			data[name] = staged[name]
			ids[name] = 17 + len(names)
			if name == "lost.txt" {
				// Own fixture created the file, but Happy cannot infer this.
				return nil, errors.New("owned create response was lost")
			}
			return deviceBatchResponse(fmt.Sprintf("{\"errno\":0,\"fs_id\":%d,\"path\":%q,\"size\":%d,\"isdir\":0}", ids[name], "/approved/"+name, len(data[name])))
		case "upload":
			name := path.Base(q.Get("path"))
			calls = append(calls, method+":"+name)
			m, err := r.MultipartReader()
			if err != nil {
				t.Fatal(err)
			}
			p, err := m.NextPart()
			if err != nil || p.FormName() != "file" || q.Get("partseq") != "0" ||
				q.Get("path") != "/approved/"+name || q.Get("uploadid") != "fixture-upload" {
				t.Fatalf("unexpected multipart part: %v", err)
			}
			body, err := io.ReadAll(p)
			if err != nil || len(body) == 0 {
				t.Fatalf("missing uploaded content: %v", err)
			}
			staged[name] = string(body)
			return deviceBatchResponse(fmt.Sprintf("{\"errno\":0,\"md5\":\"%x\"}", md5.Sum(body)))
		case "filemetas":
			name := "accepted.txt"
			calls = append(calls, method+":"+name)
			if r.Method != "GET" || q.Get("fsids") != fmt.Sprintf("[%d]", ids[name]) {
				t.Fatal("unexpected file metadata")
			}
			return deviceBatchResponse(fmt.Sprintf("{\"errno\":0,\"list\":[{\"fs_id\":%d,\"path\":%q,\"filename\":%q,\"isdir\":0,\"size\":%d,\"md5\":\"%x\",\"dlink\":\"https://d.pcs.baidu.com/file/accepted\"}]}",
				ids[name], "/approved/"+name, name, len(data[name]), md5.Sum([]byte(data[name]))))
		case "":
			calls = append(calls, "readback")
			if r.Method != "GET" || r.URL.Host != "d.pcs.baidu.com" || r.URL.Path != "/file/accepted" {
				t.Fatal("unexpected readback")
			}
			return deviceBatchResponse(data["accepted.txt"])
		}
		t.Fatalf("unexpected provider operation %q", method)
		return nil, ErrProvider
	})
	if host {
		c.baiduUpload.fence = ownedBaiduJournalTransport(t, f, "fixture-app", "/approved")
	}
	items := []BaiduDeviceBatchItem{deviceBatchItem("kept.txt", "one"), deviceBatchItem("accepted.txt", "two"), deviceBatchItem("lost.txt", "three"), deviceBatchItem("never.txt", "four")}
	review, err := c.PrepareBaiduDeviceBatch("owner", items)
	if err != nil || len(calls) != 0 || len(f.names) != 0 {
		t.Fatalf("preview had effects: %v, %v, %v", err, calls, f.names)
	}
	approve := func(context.Context) error { return nil }
	out, err := c.CommitBaiduDeviceBatch(context.Background(), "owner", review.Review, []byte("onetwothreefour"), approve)
	want := []BaiduDeviceBatchRow{
		{Name: "kept.txt", Status: "conflict"},
		{Name: "accepted.txt", Status: "stored", ID: "19", SHA256: items[1].SHA256},
		{Name: "lost.txt", Status: "unknown"},
		{Name: "never.txt", Status: "not-attempted"},
	}
	if err != nil || !out.Stopped || out.GrantExpired || !slices.Equal(out.Rows, want) {
		t.Fatalf("receipt = %+v, %v, calls=%v", out, err, calls)
	}
	if data["kept.txt"] != "remote" || data["accepted.txt"] != "two" || data["lost.txt"] != "three" ||
		data["never.txt"] != "" || !slices.Equal(f.names, []string{"accepted.txt", "lost.txt"}) ||
		calls[len(calls)-1] != "create:lost.txt" {
		t.Fatalf("wrong remote or journal state: %v, %v, %v", names, f.names, calls)
	}
	n := len(calls)
	if _, err = c.CommitBaiduDeviceBatch(context.Background(), "owner", review.Review, []byte("onetwothreefour"), approve); !errors.Is(err, ErrScope) || len(calls) != n {
		t.Fatalf("replayed a possibly committed batch: %v", err)
	}
	// A new nonce does not make a previously uncertain write ordinary.
	fresh, err := c.PrepareBaiduDeviceBatch("owner", items[2:])
	if err != nil || len(calls) != n {
		t.Fatalf("fresh review had an effect: %v, %v", err, calls)
	}
	out, err = c.CommitBaiduDeviceBatch(context.Background(), "owner", fresh.Review, []byte("threefour"), approve)
	if err != nil || !out.Stopped || !slices.Equal(out.Rows, []BaiduDeviceBatchRow{
		{Name: "lost.txt", Status: "prior-reservation"},
		{Name: "never.txt", Status: "not-attempted"},
	}) || !slices.Equal(f.names, []string{"accepted.txt", "lost.txt"}) {
		t.Fatalf("fresh approval skipped an unresolved durable fence: %+v, %v, %v", out, err, calls)
	}
}

func TestBaiduDeviceBatchRejectionRetiresOnlyExactLease(t *testing.T) {
	for _, replaced := range []bool{false, true} {
		t.Run(fmt.Sprint(replaced), func(t *testing.T) {
			calls := 0
			var c *BrowserConnection
			var f *deviceBaiduBatchFence
			var next *browserLease
			c, f = ownedDeviceBatch(t, func(r *http.Request) (*http.Response, error) {
				calls++
				if calls != 1 || r.URL.Query().Get("method") != "list" {
					t.Fatal("attempted provider I/O after definite rejection")
				}
				if replaced {
					c.mu.Lock()
					c.lease = next
					c.mu.Unlock()
				}
				return deviceBatchResponse("{\"errno\":-6}")
			})
			original := c.lease
			nextCtx, stop := context.WithCancel(context.Background())
			t.Cleanup(stop)
			next = &browserLease{owner: "owner", reader: original.reader, ctx: nextCtx, cancel: stop, expires: time.Now().Add(time.Minute)}
			review, err := c.PrepareBaiduDeviceBatch("owner", []BaiduDeviceBatchItem{deviceBatchItem("a.txt", "one")})
			if err != nil {
				t.Fatal(err)
			}
			approve := func(context.Context) error { return nil }
			out, err := c.CommitBaiduDeviceBatch(context.Background(), "owner", review.Review, []byte("one"), approve)
			want := ErrBaiduGrant
			if replaced {
				want = ErrScope
			}
			if !errors.Is(err, want) || len(out.Rows) != 0 || calls != 1 || len(f.names) != 0 {
				t.Fatalf("authority error emitted result or made changes: %+v %v %d %v", out, err, calls, f.names)
			}
			if replaced && (c.lease != next || nextCtx.Err() != nil) || !replaced && (c.lease != nil || original.ctx.Err() == nil) {
				t.Fatal("wrong lease was retired")
			}
		})
	}
}

func TestBaiduTimedIdentityRejectsOnlyItsGrant(t *testing.T) {
	const denied = `{"errno":-6}`
	for _, tc := range []struct {
		name    string
		at      int
		reply   string
		replace bool
		want    error
	}{
		{"admission denied", 0, denied, false, ErrBaiduGrant},
		{"before listing", 1, denied, false, ErrBaiduGrant},
		{"after listing", 4, denied, false, ErrBaiduGrant},
		{"late rejection", 4, denied, true, ErrScope},
		{"temporary failure", 4, `{"errno":-1}`, false, ErrScope},
		{"different identity", 4, `{"errno":0,"uk":72}`, false, ErrBaiduPairAccountChanged},
	} {
		t.Run(tc.name, func(t *testing.T) {
			n := 0
			var c *BrowserConnection
			var journal *deviceBaiduBatchFence
			var replacement *browserLease
			c, journal = ownedDeviceBatch(t, func(r *http.Request) (*http.Response, error) {
				i := n
				n++
				if i > tc.at || r.Method != http.MethodGet || r.URL.Query().Get("method") != [...]string{"uinfo", "uinfo", "list", "list", "uinfo"}[i] {
					t.Fatalf("unexpected provider request %d", i)
				}
				if i == tc.at {
					if tc.replace {
						c.mu.Lock()
						c.lease = replacement
						c.mu.Unlock()
					}
					return deviceBatchResponse(tc.reply)
				}
				if i == 2 || i == 3 {
					return deviceBatchResponse(`{"errno":0,"list":[]}`)
				}
				return deviceBatchResponse(`{"errno":0,"uk":71}`)
			})
			c.baiduUpload.currentData = func() bool { return true }
			c.lease.baiduDirectoryGrant = strings.Repeat("a", 43)
			next, stop := context.WithCancel(t.Context())
			defer stop()
			replacement = &browserLease{owner: "owner", reader: c.lease.reader, ctx: next, cancel: stop, expires: time.Now().Add(time.Minute), baiduDirectoryGrant: strings.Repeat("b", 43)}
			source, err := c.BindBaiduScheduledUpload("owner", c.folder)
			if err != nil {
				t.Fatal(err)
			}
			job, err := source.WithWriteAccount(t.Context())
			if tc.at > 0 {
				if err != nil {
					t.Fatal(err)
				}
				var result BaiduScheduledUploadRound
				result, err = job.UploadMissing(t.Context(), []BaiduCompareFile{{Name: "pending.txt", Data: []byte("pending")}}, func() bool { return true }, func(context.Context) error { return nil })
				if result != (BaiduScheduledUploadRound{}) {
					t.Fatal("failed identity exposed an upload result")
				}
			}
			if !errors.Is(err, tc.want) || n != tc.at+1 || len(journal.names) != 0 {
				t.Fatalf("timed identity gate: err=%v calls=%d", err, n)
			}
			st := c.Status("owner")
			switch {
			case tc.replace:
				if !st.Connected || st.BaiduGrantID != replacement.baiduDirectoryGrant || next.Err() != nil || source.Active() {
					t.Fatal("late failure affected current grant")
				}
			case tc.want == ErrBaiduGrant:
				if st.Connected || st.BaiduGrantID != "" || source.Active() || source.Context().Err() == nil {
					t.Fatal("rejected grant was retained")
				}
			default:
				if !st.Connected || !source.Active() {
					t.Fatal("temporary or identity mismatch retired valid grant")
				}
			}
		})
	}
}
