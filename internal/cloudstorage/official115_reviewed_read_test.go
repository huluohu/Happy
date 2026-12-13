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
)

func TestOfficial115ReviewedReadBeforeLink(t *testing.T) {
	for _, mode := range []string{"scheduled", "import", "download", "legacy"} {
		for _, change := range []string{"unchanged", "rename", "same-size", "after-link", "after-data"} {
			t.Run(mode+"/"+change, func(t *testing.T) {
				var scans, links, reads, saved int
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
						if r.Method != "POST" || r.Header.Get("Authorization") != "Bearer owned-token" {
							t.Fatal("unexpected link request")
						}
						file := map[string]any{"file_name": name, "file_size": 5, "pick_code": "fixture", "sha1": fmt.Sprintf("%x", sha1.Sum([]byte(body))), "url": map[string]string{"url": contentURL}}
						return reply(map[string]any{"state": true, "code": 0, "data": map[string]any{"32": file}})
					case "https://contents.example/file":
						reads++
						if r.URL.String() != contentURL || r.Method != "GET" || r.Header.Get("Authorization") != "" {
							t.Fatal("unexpected body request")
						}
						return result(body)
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
				job, err := c.BindOfficial115ScheduledRead("owner", "21")
				if err != nil {
					t.Fatal(err)
				}
				ctx = job.Guard(ctx, func() bool { return true })
				rows, err := job.List(ctx)
				if err != nil || len(rows) != 1 || scans != 2 {
					t.Fatal(err, scans)
				}
				save := func(_ context.Context, d Download) error {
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
