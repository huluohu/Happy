package cloudstorage

import (
	"context"
	"crypto/sha1"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"
)

type alipanReviewedTransport func(*http.Request) (*http.Response, error)

func (tr alipanReviewedTransport) RoundTrip(r *http.Request) (*http.Response, error) { return tr(r) }

// The in-memory peer deliberately keeps the timestamp, ID, size and filename
// when changing bytes. A second metadata call alone cannot pin the old row.
func TestOfficialAlipanReviewedSelection(t *testing.T) {
	for _, route := range []string{"import", "download"} {
		changes := []string{"stable", "renamed", "replaced", "between-pages", "after-list", "after-link", "link-valid", "link-at-expiry", "link-expired", "after-body", "no-hash", "no-time", "wrong-account", "wrong-scope", "missing-review", "disconnected"}
		if route == "import" {
			changes = append(changes, "grant-valid", "grant-at-expiry", "grant-expired", "grant-after-save", "reauthorized", "review-revoked", "review-relinked", "review-once")
		}
		for _, change := range changes {
			t.Run(route+"/"+change, func(t *testing.T) {
				const owner = "operator"
				const content = "https://approved.example/bytes?sig=owned"
				var pages, links, reads, saves, calls int
				selected := false
				now := time.Now().UTC()
				expires := now.Add(time.Minute)
				rechecked := false
				var grantNow, grantEnd time.Time
				checkedGrant := false
				var reconnect func()
				body := "first"
				tr := alipanReviewedTransport(func(r *http.Request) (*http.Response, error) {
					calls++
					respond := func(text string) (*http.Response, error) {
						return &http.Response{StatusCode: 200, ContentLength: int64(len(text)), Body: io.NopCloser(strings.NewReader(text))}, nil
					}
					reply := func(data any) (*http.Response, error) {
						raw, e := json.Marshal(data)
						if e != nil {
							t.Fatal(e)
						}
						return respond(string(raw))
					}
					if r.URL.String() == content {
						if r.Header.Get("Authorization") != "" || r.Method != "GET" {
							t.Fatal("credential on file request")
						}
						reads++
						return respond(body)
					}
					if r.URL.Scheme+"://"+r.URL.Host != officialAlipanOrigin {
						t.Fatal("unexpected origin")
					}
					if r.URL.Path == "/oauth/access_token" {
						return respond(`{"token_type":"Bearer","access_token":"owned-alipan-token","expires_in":600}`)
					}
					if r.Header.Get("Authorization") != "Bearer owned-alipan-token" {
						t.Fatal("wrong grant")
					}
					file := func(isList bool) map[string]any {
						name := "sample.txt"
						if selected {
							switch change {
							case "renamed":
								name = "changed.txt"
							case "replaced":
								body = "later"
							case "after-list":
								if !isList {
									body = "later"
								}
							case "after-link":
								if links > 0 {
									body = "later"
								}
							case "after-body":
								if reads > 0 {
									body = "later"
								}
							}
						}
						if change == "between-pages" && pages == 2 {
							body = "later"
						}
						row := map[string]any{"drive_id": "drive", "parent_file_id": "folder", "file_id": "sample", "name": name, "size": 5, "type": "file", "updated_at": "2026-12-06T00:00:00Z", "content_hash": fmt.Sprintf("%x", sha1.Sum([]byte(body)))}
						if change == "no-hash" {
							delete(row, "content_hash")
						}
						if change == "no-time" {
							delete(row, "updated_at")
						}
						return row
					}
					switch r.URL.Path {
					case "/oauth/users/scopes":
						account := "account"
						scope := "file:all:read"
						if selected && change == "wrong-account" {
							account = "other"
						}
						if selected && change == "wrong-scope" {
							scope = "file:all:write"
						}
						return reply(map[string]any{"id": account, "scopes": []any{map[string]string{"scope": "user:base"}, map[string]string{"scope": scope}}})
					case "/adrive/v1.0/user/getDriveInfo":
						return respond(`{"user_id":"account","default_drive_id":"drive"}`)
					case "/adrive/v1.0/openFile/list":
						pages++
						return reply(map[string]any{"items": []any{file(true)}})
					case "/adrive/v1.0/openFile/get":
						var args map[string]string
						if json.NewDecoder(r.Body).Decode(&args) != nil || args["drive_id"] != "drive" {
							t.Fatal("wrong drive")
						}
						if args["file_id"] == "folder" {
							// The final grant response arrives before the asynchronous
							// expiry timer runs. The signed URL was valid at dispatch.
							if reads == 1 && reconnect != nil {
								run := reconnect
								reconnect = nil
								run()
							}
							if reads == 1 && strings.HasPrefix(change, "grant-") {
								checkedGrant = true
								switch change {
								case "grant-valid":
									grantNow = grantEnd.Add(-time.Nanosecond)
								case "grant-at-expiry":
									grantNow = grantEnd
								case "grant-expired":
									grantNow = grantEnd.Add(time.Nanosecond)
								}
							}
							return respond(`{"drive_id":"drive","file_id":"folder","parent_file_id":"root","type":"folder"}`)
						}
						if args["file_id"] != "sample" {
							t.Fatal("wrong file")
						}
						// Advance only the signed-link clock during the last
						// metadata recheck, not the longer-lived account grant.
						if links == 1 && reads == 0 {
							rechecked = true
							switch change {
							case "link-valid":
								now = expires.Add(-time.Nanosecond)
							case "link-at-expiry":
								now = expires
							case "link-expired":
								now = expires.Add(time.Nanosecond)
							}
						}
						return reply(file(false))
					case "/adrive/v1.0/openFile/getDownloadUrl":
						links++
						return reply(map[string]any{"url": content, "method": "GET", "expiration": expires.Format(time.RFC3339Nano)})
					default:
						t.Fatal("unexpected action", r.URL.Path)
						return nil, ErrScope
					}
				})
				c, e := NewOfficialAlipanBrowser("app", "owned-private", "account", "drive", "folder", "https://happy.example/api/cloud-storage/alipan-open/oauth/callback", "https://approved.example", tr)
				if e != nil {
					t.Fatal(e)
				}
				ctx := context.Background()
				start, e := c.Begin(owner)
				if e != nil {
					t.Fatal(e)
				}
				u, e := url.Parse(start.URL)
				if e != nil {
					t.Fatal(e)
				}
				if e = c.Complete(ctx, owner, u.Query().Get("state"), "owned-code"); e != nil {
					t.Fatal(e)
				}
				defer c.Disconnect(owner)
				c.mu.Lock()
				if strings.HasPrefix(change, "grant-") {
					grantNow, grantEnd = c.clock(), c.lease.expires
					c.clock = func() time.Time { return grantNow }
				}
				c.lease.reader.(*alipanReadContract).clock = func() time.Time { return now }
				c.mu.Unlock()
				cat, e := c.List(ctx, owner)
				if change == "between-pages" {
					if e == nil || cat.Entries != nil || links != 0 || reads != 0 {
						t.Fatal("unstable list escaped")
					}
					return
				}
				if e != nil || len(cat.Entries) != 1 || pages != 2 {
					t.Fatal("list", e, pages)
				}
				row := cat.Entries[0]
				selected = true
				if change == "no-hash" || change == "no-time" {
					if row.Version != "" {
						t.Fatal("unconfirmed row marked selectable")
					}
				}
				if change == "missing-review" {
					row.Version = ""
				}
				if change == "disconnected" {
					c.Disconnect(owner)
				}
				if change == "reauthorized" || change == "review-relinked" {
					reconnect = func() {
						c.Disconnect(owner)
						next, err := c.Begin(owner)
						if err != nil {
							t.Fatal(err)
						}
						redirect, err := url.Parse(next.URL)
						if err != nil || c.Complete(ctx, owner, redirect.Query().Get("state"), "second-owned-code") != nil {
							t.Fatal("same-account replacement grant failed")
						}
					}
				}
				before := calls
				save := func(_ context.Context, d Download) error {
					if d.Entry != row || string(d.Data) != "first" || d.SHA256 != fmt.Sprintf("%x", sha256.Sum256([]byte("first"))) {
						t.Fatal("unreviewed data delivered")
					}
					saves++
					if change == "grant-after-save" {
						grantNow = grantEnd
					}
					return nil
				}
				if strings.HasPrefix(change, "review-") {
					review := AlipanImportReview{Folder: c.folder, Revision: c.Status(owner).OfficialAlipanReadRevision}
					if len(review.Revision) != 64 || c.Status("other").OfficialAlipanReadRevision != "" {
						t.Fatal("wrong owner revision")
					}
					if _, err := c.BindAlipanImport("other", review); err == nil {
						t.Fatal("foreign owner")
					}
					bound, err := c.BindAlipanImport(owner, review)
					if err != nil {
						t.Fatal(err)
					}
					if change == "review-relinked" {
						again := reconnect
						reconnect = nil
						again()
						before = calls
						if file, err := bound.Download(ctx, row); err == nil || file.Data != nil || bound.Active() || calls != before {
							t.Fatal("relinked download reached replacement lease")
						}
						err = bound.Read(ctx, row, func(context.Context, Download, BaiduImportPublish) error { t.Fatal("replaced source"); return nil })
						if err == nil || calls != before {
							t.Fatal("relinked lease touched provider", calls, before)
						}
						return
					}
					var retained BaiduImportPublish
					err = bound.Read(ctx, row, func(call context.Context, file Download, publish BaiduImportPublish) error {
						retained = publish
						if change == "review-revoked" {
							c.Disconnect(owner)
						}
						commit := func() error { return save(call, file) }
						first := publish(commit)
						if publish(commit) == nil {
							t.Fatal("repeated publication")
						}
						return first
					})
					if retained == nil || retained(func() error { t.Fatal("escaped publish"); return nil }) == nil {
						t.Fatal("missing guard")
					}
					if change == "review-revoked" && (err == nil || saves != 0) || change == "review-once" && (err != nil || saves != 1) {
						t.Fatal("wrong publication", err, saves)
					}
					return
				}
				if route == "import" {
					e = c.WithOfficialAlipanImportSource(ctx, owner, row, save)
				} else {
					type selectionReader interface {
						DownloadOfficialAlipanSelection(context.Context, string, Entry) (Download, error)
					}
					reader, ok := any(c).(selectionReader)
					if !ok {
						t.Fatal("no reviewed download entry point")
					}
					if _, err := c.Download(ctx, owner, row.ID); err == nil || calls != before {
						t.Fatal("legacy id-only read not closed")
					}
					var d Download
					d, e = reader.DownloadOfficialAlipanSelection(ctx, owner, row)
					if e == nil {
						e = save(ctx, d)
					} else if len(d.Data) > 0 {
						t.Fatal("failed download released bytes")
					}
				}
				wantLinks, wantReads, wantSaves := 0, 0, 0
				switch change {
				case "stable", "link-valid", "grant-valid", "grant-after-save":
					wantLinks, wantReads, wantSaves = 1, 1, 1
				case "after-link", "link-at-expiry", "link-expired":
					wantLinks = 1
				case "after-body", "grant-expired", "grant-at-expiry", "reauthorized":
					wantLinks, wantReads = 1, 1
				case "missing-review", "disconnected", "no-time", "no-hash":
					if calls != before {
						t.Fatal("unreviewed selection made a request")
					}
				}
				if strings.HasPrefix(change, "link-") && (!rechecked || !c.Status(owner).Connected || (change != "link-valid" && e != ErrScope)) {
					t.Fatal("wrong signed-link boundary", change, rechecked, e)
				}
				if change == "reauthorized" && (reconnect != nil || !c.Status(owner).Connected) {
					t.Fatal("old import affected the replacement approval")
				}
				if strings.HasPrefix(change, "grant-") && (!checkedGrant || (change != "grant-valid" && e != ErrScope)) {
					t.Fatal("wrong local import boundary", change, checkedGrant, e)
				}
				if (e == nil) != (change == "stable" || change == "link-valid" || change == "grant-valid") || links != wantLinks || reads != wantReads || saves != wantSaves {
					t.Fatalf("err=%v links=%d bytes=%d saves=%d", e, links, reads, saves)
				}
			})
		}
	}
}
