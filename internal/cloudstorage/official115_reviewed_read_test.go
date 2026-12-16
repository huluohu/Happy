package cloudstorage

import (
	"context"
	"crypto/sha1"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"
)

type official115CloseHook struct {
	io.ReadCloser
	onClose func()
}

func (b *official115CloseHook) Close() error {
	b.onClose()
	return b.ReadCloser.Close()
}

func TestOfficial115ReviewedReadBeforeLink(t *testing.T) {
	for _, mode := range []string{"scheduled", "import", "download", "legacy"} {
		changes := []string{"unchanged", "rename", "same-size", "after-link", "after-data"}
		if mode != "scheduled" {
			changes = append(changes, "expiry-scan", "expiry-link", "expiry-prebody", "expiry-body", "expiry-final", "owner-guard")
		}
		if mode == "import" {
			changes = append(changes, "expiry-before-save", "expiry-in-save")
		}
		for _, change := range changes {
			t.Run(mode+"/"+change, func(t *testing.T) {
				var scans, links, reads, saved int
				now := time.Now()
				end := now.Add(300 * time.Second)
				expire := func(phase string) {
					if change == phase {
						now = end
					}
				}
				const contentURL = "https://contents.example/file?fixture=1"
				name, body := "only.txt", "first"
				tr := official115TestTransport(func(r *http.Request) (*http.Response, error) {
					result := func(payload string) (*http.Response, error) {
						return &http.Response{StatusCode: 200, ContentLength: int64(len(payload)), Body: io.NopCloser(strings.NewReader(payload))}, nil
					}
					reply := func(v any) (*http.Response, error) {
						data, e := json.Marshal(v)
						if e != nil {
							t.Fatal(e)
						}
						return result(string(data))
					}
					switch r.URL.Scheme + "://" + r.URL.Host + r.URL.Path {
					case official115CodeToToken:
						return result(`{"state":1,"code":0,"data":{"access_token":"owned-token","expires_in":300}}`)
					case official115ListURL:
						scans++
						if r.Method != "GET" || r.URL.Query().Get("cid") != "21" {
							t.Fatal("wrong folder")
						}
						if scans > 2 {
							switch {
							case reads != 0:
								expire("expiry-final")
							case links != 0:
								expire("expiry-prebody")
							default:
								expire("expiry-scan")
							}
						}
						if scans > 2 && (mode != "legacy" || scans > 4) {
							switch change {
							case "rename":
								name = "other.txt"
							case "same-size":
								body = "later"
							case "after-link":
								if links > 0 {
									body = "later"
								}
							case "after-data":
								if reads > 0 {
									body = "later"
								}
							}
						}
						row := map[string]any{"fid": "32", "pid": "21", "aid": "1", "fc": "1", "fn": name, "fs": 5, "fta": "1", "upt": 44, "pc": "fixture", "sha1": fmt.Sprintf("%x", sha1.Sum([]byte(body)))}
						return reply(map[string]any{"state": true, "code": 0, "data": []any{row}, "cid": 21, "offset": 0, "limit": 1, "count": 1, "cur": 1})
					case official115FilesOrigin + official115Download:
						links++
						expire("expiry-link")
						if r.Method != "POST" || r.Header.Get("Authorization") != "Bearer owned-token" {
							t.Fatal("unexpected link request")
						}
						file := map[string]any{"file_name": name, "file_size": 5, "pick_code": "fixture", "sha1": fmt.Sprintf("%x", sha1.Sum([]byte(body))), "url": map[string]string{"url": contentURL}}
						return reply(map[string]any{"state": true, "code": 0, "data": map[string]any{"32": file}})
					case "https://contents.example/file":
						reads++
						expire("expiry-body")
						if r.URL.String() != contentURL || r.Method != "GET" || r.Header.Get("Authorization") != "" {
							t.Fatal("unexpected body request")
						}
						response, e := result(body)
						if change == "expiry-before-save" {
							// The last scan has already succeeded when download returns
							// and closes its data response, before local admission.
							response.Body = &official115CloseHook{response.Body, func() { expire("expiry-before-save") }}
						}
						return response, e
					default:
						t.Fatal("unexpected transport request")
						return nil, ErrScope
					}
				})
				ctx := context.Background()
				c, err := NewOfficial115Browser("original", "owned-private", "21", "https://happy.example/api/cloud-storage/115-open/oauth/callback", "https://contents.example", tr)
				if err != nil {
					t.Fatal(err)
				}
				c.clock = func() time.Time { return now }
				start, err := c.Begin("owner")
				if err != nil {
					t.Fatal(err)
				}
				u, err := url.Parse(start.URL)
				if err != nil {
					t.Fatal(err)
				}
				if err = c.Complete(ctx, "owner", u.Query().Get("state"), "owned-code"); err != nil {
					t.Fatal(err)
				}
				if scans != 2 || links != 0 || reads != 0 {
					t.Fatal("callback did not verify just the configured folder", scans, links, reads)
				}
				scans = 0
				defer c.Disconnect("owner")
				job, err := c.BindOfficial115ScheduledRead("owner", "21", c.Status("owner").Official115ReadRevision)
				if err != nil {
					t.Fatal(err)
				}
				ctx = job.Guard(ctx, func() bool { return true })
				rows, err := job.List(ctx)
				if err != nil || len(rows) != 1 || scans != 2 {
					t.Fatal(err, scans)
				}
				if strings.HasPrefix(change, "expiry-") {
					// A direct request does not inherit a scheduled job's lease guard.
					ctx = context.Background()
				}
				if change == "owner-guard" {
					ctx = job.Guard(context.Background(), func() bool { return false })
				}
				save := func(call context.Context, d Download) error {
					if change == "expiry-in-save" {
						if _, ok := call.Deadline(); !ok || call.Err() != nil {
							t.Fatal("local admission missing a live operation deadline")
						}
						expire("expiry-in-save")
					}
					if d.Entry != rows[0] || string(d.Data) != "first" {
						t.Fatal("saved changed entry")
					}
					saved++
					return nil
				}
				if mode != "import" {
					var got Download
					switch mode {
					case "scheduled":
						got, err = job.Read(ctx, rows[0])
					case "legacy":
						got, err = c.Download(ctx, "owner", rows[0].ID)
					case "download":
						invalid := rows[0]
						invalid.Version = ""
						if _, e := c.DownloadOfficial115Selection(ctx, "owner", invalid); !errors.Is(e, ErrInvalid) || scans != 2 {
							t.Fatal("missing version triggered a read", e, scans)
						}
						got, err = c.DownloadOfficial115Selection(ctx, "owner", rows[0])
					}
					if err == nil {
						err = save(ctx, got)
					} else if len(got.Data) > 0 {
						t.Fatal("exposed invalid bytes")
					}
				} else {
					err = c.WithOfficial115ImportSource(ctx, "owner", rows[0], save)
				}
				if strings.HasPrefix(change, "expiry-") || change == "owner-guard" {
					base := 2
					if mode != "import" && change != "expiry-scan" && change != "owner-guard" {
						base += 2 // direct downloads obtain a stable roster first
					}
					want := map[string][4]int{
						"owner-guard":    {2, 0, 0, 0},
						"expiry-scan":    {base + 1, 0, 0, 0},
						"expiry-link":    {base + 1, 1, 0, 0},
						"expiry-prebody": {base + 2, 1, 0, 0},
						"expiry-body":    {base + 2, 1, 1, 0},
						"expiry-final":   {base + 3, 1, 1, 0},
						// The byte stream closed after the final scan.
						"expiry-before-save": {base + 3, 1, 1, 0},
						// An admitted save is not rolled back or retried.
						"expiry-in-save": {base + 3, 1, 1, 1},
					}[change]
					if (!errors.Is(err, ErrScope) && !errors.Is(err, ErrIncomplete)) || [4]int{scans, links, reads, saved} != want {
						t.Fatalf("wrong operation boundary: err=%v scans=%d links=%d reads=%d saves=%d want=%v", err, scans, links, reads, saved, want)
					}
					return
				}
				wantLinks, wantReads, wantSaved, wantErr := 0, 0, 0, ErrIncomplete
				switch change {
				case "unchanged":
					wantLinks, wantReads, wantSaved, wantErr = 1, 1, 1, nil
				case "after-link":
					wantLinks = 1
				case "after-data":
					wantLinks, wantReads = 1, 1
				}
				if !errors.Is(err, wantErr) || links != wantLinks || reads != wantReads || saved != wantSaved {
					t.Fatalf("err=%v links=%d reads=%d saved=%d", err, links, reads, saved)
				}
			})
		}
	}
}

func TestOfficial115LateUnauthorizedDoesNotRetireReplacement(t *testing.T) {
	fetching, release := make(chan struct{}), make(chan struct{})
	exchanges := 0
	hold := false
	tr := official115TestTransport(func(r *http.Request) (*http.Response, error) {
		wire := func(status int, payload string) (*http.Response, error) {
			return &http.Response{StatusCode: status, Body: io.NopCloser(strings.NewReader(payload))}, nil
		}
		switch r.URL.Scheme + "://" + r.URL.Host + r.URL.Path {
		case official115CodeToToken:
			exchanges++
			return wire(200, fmt.Sprintf(`{"state":1,"code":0,"data":{"access_token":"owned-%d","expires_in":300}}`, exchanges))
		case official115ListURL:
			if r.Header.Get("Authorization") == "Bearer owned-1" && hold {
				close(fetching)
				<-release // A late transport result, despite cancellation.
				return wire(401, "")
			}
			return wire(200, `{"state":true,"code":0,"data":[],"cid":21,"offset":0,"limit":1,"count":0,"cur":1}`)
		default:
			return nil, ErrScope
		}
	})
	const owner = "owner"
	c, err := NewOfficial115Browser("owned", "owned-private", "21", "https://happy.example/api/cloud-storage/115-open/oauth/callback", "https://contents.example", tr)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Disconnect(owner)
	connect := func() string {
		t.Helper()
		start, e := c.Begin(owner)
		if e != nil {
			t.Fatal(e)
		}
		u, e := url.Parse(start.URL)
		if e != nil {
			t.Fatal(e)
		}
		if e = c.Complete(t.Context(), owner, u.Query().Get("state"), "owned-code"); e != nil {
			t.Fatal(e)
		}
		return c.Status(owner).Official115ReadRevision
	}
	original := connect()
	hold = true
	result := make(chan error, 1)
	go func() { _, e := c.List(t.Context(), owner); result <- e }()
	released := false
	defer func() {
		if !released {
			close(release)
		}
	}()
	select {
	case <-fetching:
	case <-time.After(5 * time.Second):
		t.Fatal("old read never dispatched")
	}
	if !c.DisconnectOfficial115Reviewed(owner, original, "") {
		t.Fatal("revoke original")
	}
	replacement := connect()
	// Let the old result proceed and wait before checking the current grant.
	close(release)
	released = true
	select {
	case e := <-result:
		if !errors.Is(e, ErrScope) && !errors.Is(e, ErrProvider) {
			t.Fatalf("retired operation: %v", e)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("old read never returned")
	}
	if got := c.Status(owner); !got.Connected || got.Official115ReadRevision != replacement || original == replacement {
		t.Fatal("late result retired replacement")
	}
	if catalog, e := c.List(t.Context(), owner); e != nil || catalog.Coverage != AuthorizedSubset {
		t.Fatalf("replacement cannot read: %v", e)
	}
}
