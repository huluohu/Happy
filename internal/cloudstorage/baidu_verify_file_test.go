package cloudstorage

import (
	"context"
	"errors"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"
)

func TestBaiduVerifyBatchBounds(t *testing.T) {
	ref := BaiduFileDigest{Name: "report.txt", Size: 3, SHA256: strings.Repeat("a", 64)}
	different := ref
	different.Name = "other.txt"
	alias := ref
	alias.Name = "Report.txt"
	large := make([]BaiduFileDigest, 5)
	for i := range large {
		large[i] = BaiduFileDigest{Name: string(rune('a'+i)) + ".bin", Size: 16 << 20, SHA256: ref.SHA256}
	}
	for _, in := range [][]BaiduFileDigest{nil, {ref, alias}, large, make([]BaiduFileDigest, 9), {{Name: "a", SHA256: "broken", Size: 3}}} {
		if _, err := baiduVerifyKeys(in); !errors.Is(err, ErrInvalid) {
			t.Errorf("accepted invalid input with %d entries", len(in))
		}
	}
	if keys, err := baiduVerifyKeys([]BaiduFileDigest{ref, different}); err != nil || keys["other.txt"] != 1 || len(keys) != 2 {
		t.Fatalf("bad ordering %v: %v", keys, err)
	}
}

type verifyGrantFixtureTransport func(*http.Request) (*http.Response, error)

func (f verifyGrantFixtureTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	return f(r)
}

func TestBaiduRecoveryVerifyRetiresOnlyRejectedGrant(t *testing.T) {
	const list = "{\"errno\":0,\"list\":[{\"fs_id\":42,\"path\":\"/approved/report.txt\",\"server_filename\":\"report.txt\",\"isdir\":0,\"size\":3}]}"
	const meta = "{\"errno\":0,\"list\":[{\"fs_id\":42,\"path\":\"/approved/report.txt\",\"filename\":\"report.txt\",\"isdir\":0,\"size\":3,\"md5\":\"900150983cd24fb0d6963f7d28e17f72\",\"dlink\":\"https://d.pcs.baidu.com/file/fixture\"}]}"
	const reject = "{\"errno\":-6}"
	ok := []string{list, meta, "abc", meta, list}
	for _, tc := range []struct {
		name     string
		at       int
		replaced bool
	}{
		{"first roster", 0, false},
		{"metadata before content", 1, false},
		{"post-content metadata", 3, false},
		{"final roster after verified content", 4, false},
		{"late rejection preserves replacement", 4, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx, stop := context.WithCancel(context.Background())
			t.Cleanup(stop)
			nextCtx, nextStop := context.WithCancel(context.Background())
			t.Cleanup(nextStop)
			c := &BrowserConnection{provider: "baidu", clock: time.Now,
				openDirectory: func(context.Context, string) (*baiduDirectorySession, error) { panic("no consent request expected") }}
			n := 0
			var replacement *browserLease
			tr := verifyGrantFixtureTransport(func(r *http.Request) (*http.Response, error) {
				i := n
				n++
				if i >= len(ok) {
					t.Fatalf("unplanned provider request %d", i)
				}
				want := "list"
				if i == 1 || i == 3 {
					want = "filemetas"
				}
				if i == 2 {
					want = ""
				}
				if r.Method != http.MethodGet || r.URL.Query().Get("method") != want {
					t.Fatalf("unplanned provider method on call %d", i)
				}
				body := ok[i]
				if i == tc.at {
					body = reject
					switch tc.at {
					case 1:
						body = `{"errno":20017}`
					case 3:
						body = `{"errno":31045}`
					}
					if tc.replaced {
						c.mu.Lock()
						c.lease = replacement
						c.mu.Unlock()
					}
				}
				return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(strings.NewReader(body)), ContentLength: int64(len(body))}, nil
			})
			reader, err := newBaiduApprovedCatalog("https://baidu-owned.invalid", "/approved", "fixture-token", tr)
			if err != nil {
				t.Fatal(err)
			}
			c.lease = &browserLease{owner: "owner", reader: reader, ctx: ctx, cancel: stop, expires: time.Now().Add(time.Minute)}
			replacement = &browserLease{owner: "owner", reader: reader, ctx: nextCtx, cancel: nextStop, expires: time.Now().Add(time.Minute)}
			files := []BaiduFileDigest{{Name: "report.txt", Size: 3, SHA256: "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"}}
			live := func() bool { return true }
			got, err := c.VerifyBaiduFiles(context.Background(), "owner", "", files, live, nil)
			wantErr := ErrBaiduGrant
			if tc.replaced {
				wantErr = ErrScope
			}
			if got != nil || !errors.Is(err, wantErr) || n != tc.at+1 {
				t.Fatalf("rejected batch exposed verdict or continued I/O: got=%v err=%v calls=%d", got, err, n)
			}
			if tc.replaced {
				if c.lease != replacement || nextCtx.Err() != nil || !c.Status("owner").Connected {
					t.Fatal("late rejection retired replacement authority")
				}
				return
			}
			if c.Status("owner").Connected || ctx.Err() == nil {
				t.Fatal("rejected authority still active")
			}
			if got, err = c.VerifyBaiduFiles(context.Background(), "owner", "", files, live, nil); got != nil || !errors.Is(err, ErrScope) || n != tc.at+1 {
				t.Fatalf("recovery replayed retired authority: %v %v (%d requests)", got, err, n)
			}
		})
	}
}

// A saved receipt may be invalidated after its metadata was requested and
// before the verifier can open the body. The transport below has no network.
func TestBaiduVerifyReceiptRechecksLiveBeforeOpeningBody(t *testing.T) {
	const list = `{"errno":0,"list":[{"fs_id":42,"path":"/approved/report.txt","server_filename":"report.txt","isdir":0,"size":3}]}`
	const meta = `{"errno":0,"list":[{"fs_id":42,"path":"/approved/report.txt","filename":"report.txt","isdir":0,"size":3,"md5":"900150983cd24fb0d6963f7d28e17f72","dlink":"https://d.pcs.baidu.com/file/fixture"}]}`
	live, calls := true, 0
	tr := verifyGrantFixtureTransport(func(r *http.Request) (*http.Response, error) {
		calls++
		switch r.URL.Query().Get("method") {
		case "list":
			return deviceBatchResponse(list)
		case "filemetas":
			live = false
			return deviceBatchResponse(meta)
		default:
			t.Fatal("expired local receipt opened provider body")
			return nil, ErrProvider
		}
	})
	reader, err := newBaiduApprovedCatalog("https://baidu-owned.invalid", "/approved", "fixture-token", tr)
	if err != nil {
		t.Fatal(err)
	}
	ctx, stop := context.WithCancel(t.Context())
	defer stop()
	c := &BrowserConnection{provider: "baidu", clock: time.Now,
		openDirectory: func(context.Context, string) (*baiduDirectorySession, error) { panic("no consent request expected") }}
	c.lease = &browserLease{owner: "owner", reader: reader, ctx: ctx, cancel: stop, expires: time.Now().Add(time.Minute)}
	proof := BaiduFileDigest{Name: "report.txt", Size: 3, SHA256: "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"}
	got, err := c.VerifyBaiduFiles(ctx, "owner", "", []BaiduFileDigest{proof}, func() bool { return live }, nil)
	if got != nil || !errors.Is(err, ErrScope) || calls != 2 || !c.Status("owner").Connected {
		t.Fatalf("invalidated receipt returned proof, made extra requests, or revoked healthy grant: %v %v calls=%d", got, err, calls)
	}
}

func TestBaiduRecoveryAccountGrantRejection(t *testing.T) {
	const ok = `{"errno":0,"uk":71}`
	const rejected = `{"errno":-6}`
	const empty = `{"errno":0,"list":[]}`
	grant, fresh := strings.Repeat("a", 43), strings.Repeat("b", 43)
	for _, tc := range []struct {
		name, reply string
		at          int
		replaced    bool
		want        error
	}{
		{"first identity denied", rejected, 0, false, ErrBaiduGrant},
		{"last identity denied", rejected, 3, false, ErrBaiduGrant},
		{"expired identity", `{"errno":20016}`, 0, false, ErrBaiduGrant},
		{"late denial", rejected, 3, true, ErrScope},
		{"unavailable identity", `{"errno":0}`, 0, false, ErrBaiduRecoveryAccount},
		{"temporary failure", `{"errno":-1}`, 3, false, ErrBaiduRecoveryAccount},
		{"malformed denial", `{"errno":-6,"errno":0}`, 0, false, ErrBaiduRecoveryAccount},
		{"account changed", `{"errno":0,"uk":72}`, 3, false, ErrBaiduRecoveryAccount},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			next, stop := context.WithCancel(t.Context())
			defer stop()
			c := &BrowserConnection{provider: "baidu", clock: time.Now, folder: "/approved", baiduDirectoryApp: "ownedBaidu",
				openDirectory: func(context.Context, string) (*baiduDirectorySession, error) { panic("unexpected reauthorization") }}
			var replacement *browserLease
			calls := 0
			tr := verifyGrantFixtureTransport(func(r *http.Request) (*http.Response, error) {
				i := calls
				calls++
				if i > tc.at || r.Method != http.MethodGet || r.URL.Query().Get("method") != [...]string{"uinfo", "list", "list", "uinfo"}[i] {
					t.Fatalf("unexpected provider call %d", i)
				}
				body := empty
				if i == 0 {
					body = ok
				}
				if i == tc.at {
					body = tc.reply
					if tc.replaced {
						c.mu.Lock()
						c.lease = replacement
						c.mu.Unlock()
					}
				}
				return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(body)), ContentLength: int64(len(body))}, nil
			})
			reader, err := newBaiduApprovedCatalog("https://baidu-owned.invalid", c.folder, "fixture-token", tr)
			if err != nil {
				t.Fatal(err)
			}
			c.lease = &browserLease{owner: "owner", reader: reader, ctx: ctx, cancel: cancel, expires: time.Now().Add(time.Minute), baiduDirectoryGrant: grant}
			replacement = &browserLease{owner: "owner", reader: reader, ctx: next, cancel: stop, expires: time.Now().Add(time.Minute), baiduDirectoryGrant: fresh}
			var pinned string
			verify := func() ([]string, error) {
				return c.VerifyBaiduFiles(t.Context(), "owner", grant, []BaiduFileDigest{{Name: "report.txt", Size: 3, SHA256: strings.Repeat("a", 64)}},
					func() bool { return true }, func(folder, key string) bool {
						if pinned == "" {
							pinned = key
						}
						return folder == c.folder && key != "" && key == pinned
					})
			}
			got, err := verify()
			if got != nil || !errors.Is(err, tc.want) || calls != tc.at+1 {
				t.Fatalf("unexpected recovery: %v %v calls=%d", got, err, calls)
			}
			status := c.Status("owner")
			if tc.want == ErrBaiduRecoveryAccount {
				if !status.Connected || status.BaiduGrantID != grant || ctx.Err() != nil {
					t.Fatal("ambiguous result retired live authorization")
				}
				return
			}
			if tc.replaced {
				if !status.Connected || status.BaiduGrantID != fresh || next.Err() != nil {
					t.Fatal("retired replacement")
				}
			} else if status.Connected || status.BaiduGrantID != "" || ctx.Err() == nil {
				t.Fatal("rejected grant still connected")
			}
			if got, e := verify(); got != nil || !errors.Is(e, ErrBaiduRecoveryGrant) || calls != tc.at+1 {
				t.Fatal("old proof reached provider again")
			}
		})
	}
}
