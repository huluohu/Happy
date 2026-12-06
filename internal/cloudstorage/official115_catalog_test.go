package cloudstorage

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strings"
	"testing"
)

type official115TestTransport func(*http.Request) (*http.Response, error)

func (f official115TestTransport) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestOfficial115CatalogCompleteStableDirectPages(t *testing.T) {
	const folder = "9007199254740993" // exact ID above the JS integer precision boundary
	for _, tc := range []struct {
		name     string
		want     error
		requests int
	}{
		{"stable", nil, 4}, {"drift", ErrIncomplete, 4}, {"duplicate", ErrIncomplete, 2},
		{"foreign", ErrScope, 2}, {"failed-page", ErrProvider, 2}, {"redirect", ErrProvider, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			calls := 0
			transport := official115TestTransport(func(r *http.Request) (*http.Response, error) {
				calls++
				if r.Method != "GET" || r.URL.Scheme != "https" || r.URL.Host != "proapi.115.com" ||
					r.URL.Path != "/open/ufile/files" || r.Header.Get("Authorization") != "Bearer owned-fixture" ||
					r.URL.Query().Get("cid") != folder || r.URL.Query().Get("cur") != "1" ||
					r.Header.Get("Accept-Encoding") != "identity" {
					t.Fatal("unexpected request contract", r.URL)
				}
				offset := (calls - 1) % 2
				if r.URL.Query().Get("offset") != string(byte('0'+offset)) {
					t.Fatal("unexpected page offset")
				}
				if tc.name == "redirect" {
					return &http.Response{StatusCode: 302, Header: http.Header{"Location": {"https://unapproved.invalid/"}}, Body: io.NopCloser(strings.NewReader(""))}, nil
				}
				row := map[string]any{"fid": "31", "pid": folder, "aid": "1", "fc": "0", "fn": "folder", "upt": 42}
				if offset == 1 {
					row = map[string]any{"fid": "32", "pid": folder, "aid": "1", "fc": "1", "fn": "only.txt", "fs": 5, "fta": "1", "upt": 44, "pc": "test-pick", "sha1": "owned-synthetic-metadata"}
					switch tc.name {
					case "duplicate":
						row["fid"] = "31"
					case "foreign":
						row["pid"] = "8"
					case "drift":
						if calls == 4 {
							row["upt"] = 45
						}
					}
				}
				code, ok := 0, true
				if tc.name == "failed-page" && offset == 1 {
					code, ok = 500, false
				}
				payload := map[string]any{"state": ok, "code": code, "data": []any{row}, "cid": json.Number(folder),
					"offset": offset, "limit": 1, "count": 2, "cur": 1}
				b, e := json.Marshal(payload)
				if e != nil {
					t.Fatal(e)
				}
				return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(string(b)))}, nil
			})
			c, e := newOfficial115Catalog("owned-fixture", folder, transport)
			if e != nil {
				t.Fatal(e)
			}
			got, e := c.List(context.Background())
			if !errors.Is(e, tc.want) || calls != tc.requests {
				t.Fatalf("err=%v calls=%d", e, calls)
			}
			if tc.want != nil {
				if len(got.Entries) != 0 {
					t.Fatal("partial page was returned")
				}
				return
			}
			if got.Coverage != AuthorizedSubset || len(got.Entries) != 2 || got.Entries[0].Kind != KindFolder ||
				got.Entries[1] != (Entry{ID: "32", Name: "only.txt", Kind: KindBinary, Bytes: 5}) ||
				c.Features().ProvesAbsence || c.Features().VerifiedBinaryDownload {
				t.Fatalf("unverified claims or rows: %+v", got)
			}
		})
	}
}
