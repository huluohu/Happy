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

type baiduReceiptAccountTransport func(*http.Request) (*http.Response, error)

func (f baiduReceiptAccountTransport) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestBaiduPairReceiptAccountBoundary(t *testing.T) {
	const app, folder = "ownedBaidu", "/approved"
	const list = `{"errno":0,"list":[{"fs_id":42,"path":"/approved/report.txt","server_filename":"report.txt","isdir":0,"size":3}]}`
	const meta = `{"errno":0,"list":[{"fs_id":42,"path":"/approved/report.txt","filename":"report.txt","isdir":0,"size":3,"md5":"900150983cd24fb0d6963f7d28e17f72","dlink":"https://d.pcs.baidu.com/file/fixture"}]}`
	const original = `{"errno":0,"uk":71}`
	const changed = `{"errno":0,"uk":72}`
	grant, revision := strings.Repeat("a", 43), strings.Repeat("c", 48)
	files := []BaiduFileDigest{{Name: "report.txt", Size: 3, SHA256: "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"}}
	for _, tc := range []struct {
		name  string
		want  error
		reads int
	}{
		{"same account", nil, 7},
		{"different account", ErrBaiduRecoveryAccount, 1},
		{"changed after body", ErrBaiduRecoveryAccount, 7},
		{"missing identity", ErrBaiduRecoveryAccount, 1},
		{"different revision", ErrBaiduRecoveryAccount, 1},
		{"preset disagrees", ErrBaiduRecoveryAccount, 1},
		{"preset agrees", nil, 7},
		{"different grant", ErrBaiduRecoveryGrant, 0},
		{"owner retired", ErrScope, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			calls := 0
			tr := baiduReceiptAccountTransport(func(r *http.Request) (*http.Response, error) {
				i := calls
				calls++
				want := []string{"uinfo", "uinfo", "list", "filemetas", "", "filemetas", "list", "uinfo"}
				if r.Method != http.MethodGet || i >= len(want) || r.URL.Query().Get("method") != want[i] {
					t.Fatalf("unexpected request #%d", i)
				}
				body := original
				switch i {
				case 1:
					if tc.name == "different account" {
						body = changed
					}
					if tc.name == "missing identity" {
						body = `{"errno":0}`
					}
				case 2, 6:
					body = list
				case 3, 5:
					body = meta
				case 4:
					body = "abc"
				case 7:
					if tc.name == "changed after body" {
						body = changed
					}
				}
				return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(body)), ContentLength: int64(len(body))}, nil
			})
			reader, err := newBaiduApprovedCatalog("https://baidu-owned.invalid", folder, "fixture-token", tr)
			if err != nil {
				t.Fatal(err)
			}
			key, err := reader.baiduAccountBinding(ctx, app)
			if err != nil || calls != 1 {
				t.Fatal("original provider identity unavailable", err)
			}
			account, err := NewBaiduPairReceiptAccount(revision, key)
			if err != nil {
				t.Fatal(err)
			}
			var preset func(string, string) bool
			if tc.name == "preset agrees" || tc.name == "preset disagrees" {
				preset = func(f, k string) bool { return tc.name == "preset agrees" && f == folder && k == key }
			}
			rev := revision
			if tc.name == "different revision" {
				rev = strings.Repeat("d", 48)
			}
			pin, err := account.Verifier(rev, folder, preset)
			if err != nil || pin == nil {
				t.Fatal("missing verifier", err)
			}
			if pin("/other", key) {
				t.Fatal("directory changed")
			}
			c := &BrowserConnection{provider: "baidu", folder: folder, baiduDirectoryApp: app, clock: time.Now,
				openDirectory: func(context.Context, string) (*baiduDirectorySession, error) { panic("unexpected consent") }}
			c.lease = &browserLease{owner: "owner", reader: reader, ctx: ctx, cancel: cancel, expires: time.Now().Add(time.Minute), baiduDirectoryGrant: grant}
			expected := grant
			if tc.name == "different grant" {
				expected = strings.Repeat("b", 43)
			}
			got, err := c.VerifyBaiduFiles(ctx, "owner", expected, files, func() bool { return tc.name != "owner retired" }, pin)
			if !errors.Is(err, tc.want) || calls != tc.reads+1 || ctx.Err() != nil || !c.Status("owner").Connected {
				t.Fatalf("result=%v err=%v provider reads=%d", got, err, calls-1)
			}
			if tc.want != nil && got != nil || tc.want == nil && (len(got) != 1 || got[0] != "equal") {
				t.Fatalf("unexpected comparison %v", got)
			}
		})
	}
}

func TestBaiduPairReceiptRejectsMissingProof(t *testing.T) {
	rev, key := strings.Repeat("c", 48), strings.Repeat("a", 64)
	for _, bad := range [][2]string{{"", key}, {rev, ""}, {rev, strings.Repeat("Z", 64)}, {strings.Repeat("x", 48), key}} {
		if _, err := NewBaiduPairReceiptAccount(bad[0], bad[1]); !errors.Is(err, ErrBaiduRecoveryAccount) {
			t.Fatal("accepted invalid account or job")
		}
	}
	if pin, err := (BaiduPairReceiptAccount{}).Verifier(rev, "/approved", nil); pin != nil || !errors.Is(err, ErrBaiduRecoveryAccount) {
		t.Fatal("absent proof became a verifier")
	}
}
