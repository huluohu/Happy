package cloudstorage

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"
)

func TestOfficialAlipanQRUsesOnlyApprovedFixedFolder(t *testing.T) {
	for _, mode := range []string{"approved", "foreign-qr", "unknown-exchange"} {
		t.Run(mode, func(t *testing.T) {
			now := time.Now()
			confirm, exchanged := false, 0
			var challenge string
			transport := alipanReviewedTransport(func(r *http.Request) (*http.Response, error) {
				if r.URL.Host != "openapi.alipan.com" || r.URL.Scheme != "https" {
					t.Fatalf("wrong owned authorization endpoint %s", r.URL.Host)
				}
				reply := func(body string) (*http.Response, error) {
					return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(body))}, nil
				}
				switch r.URL.Path {
				case "/oauth/authorize/qrcode":
					var b struct {
						App       string   `json:"client_id"`
						Scopes    []string `json:"scopes"`
						Challenge string   `json:"code_challenge"`
						Method    string   `json:"code_challenge_method"`
					}
					d := json.NewDecoder(r.Body)
					d.DisallowUnknownFields()
					if r.Method != "POST" || r.Header.Get("Authorization") != "" || d.Decode(&b) != nil ||
						b.App != "owned-app" || b.Method != "S256" || len(b.Challenge) != 43 ||
						len(b.Scopes) != 2 || b.Scopes[0] != "user:base" || b.Scopes[1] != "file:all:read" {
						t.Fatal("unexpected official QR request")
					}
					challenge = b.Challenge
					if mode == "foreign-qr" {
						return reply(`{"sid":"owned-sid","qrCodeUrl":"https://foreign.example/qr"}`)
					}
					return reply(`{"sid":"owned-sid","qrCodeUrl":"https://www.alipan.com/o/qr?sid=owned-sid"}`)
				case "/oauth/qrcode/owned-sid/status":
					if r.Method != "GET" || r.Header.Get("Authorization") != "" {
						t.Fatal("QR poll exposed an unrelated credential")
					}
					if confirm {
						return reply(`{"status":"LoginSuccess","authCode":"owned-code"}`)
					}
					return reply(`{"status":"ScanSuccess"}`)
				case "/oauth/access_token":
					var b struct {
						App      string `json:"client_id"`
						Type     string `json:"grant_type"`
						Code     string `json:"code"`
						Verifier string `json:"code_verifier"`
					}
					d := json.NewDecoder(r.Body)
					d.DisallowUnknownFields()
					if r.Method != "POST" || d.Decode(&b) != nil || b.App != "owned-app" ||
						b.Type != "authorization_code" || b.Code != "owned-code" ||
						r.Header.Get("Authorization") != "" || !confirm {
						t.Fatal("unexpected or premature exchange")
					}
					sum := sha256.Sum256([]byte(b.Verifier))
					if len(b.Verifier) != 43 || base64.RawURLEncoding.EncodeToString(sum[:]) != challenge {
						t.Fatal("exchange does not match the original review")
					}
					exchanged++
					if mode == "unknown-exchange" {
						return nil, errors.New("owned response lost")
					}
					return reply(`{"token_type":"Bearer","access_token":"owned-token","expires_in":7200,"refresh_token":"unused"}`)
				case "/oauth/users/scopes":
					return reply(`{"id":"owned-account","scopes":[{"scope":"user:base"},{"scope":"file:all:read"}]}`)
				case "/adrive/v1.0/user/getDriveInfo":
					return reply(`{"user_id":"owned-account","default_drive_id":"owned-drive"}`)
				case "/adrive/v1.0/openFile/get":
					return reply(`{"drive_id":"owned-drive","file_id":"owned-folder","parent_file_id":"root","type":"folder"}`)
				default:
					t.Fatalf("unexpected request: %s", r.URL.Path)
					return nil, ErrScope
				}
			})
			b, err := NewOfficialAlipanQRBrowser("owned-app", "owned-account", "owned-drive", "owned-folder", "https://files.example", transport)
			if err != nil {
				t.Fatal(err)
			}
			b.clock = func() time.Time { return now }
			b.alipanQR.clock = b.clock
			start, err := b.BeginAlipanQR(t.Context(), "local-owner")
			if mode == "foreign-qr" {
				if !errors.Is(err, ErrScope) || exchanged != 0 || start.QRPNG != "" {
					t.Fatal("foreign QR origin survived", err)
				}
				return
			}
			if err != nil || start.URL != "" || len(start.Handle) != 43 || !strings.HasPrefix(start.QRPNG, "iVBORw0KGgo") {
				t.Fatal("official QR was not locally rendered", err)
			}
			before := b.Status("local-owner")
			if !before.Awaiting || !before.OfficialAlipanQR || before.Connected || before.AlipanQR || b.RetireIdleOfficialAlipanQR() {
				t.Fatal("wrong managed QR approval state", before)
			}
			if s, e := b.PollAlipanQR(t.Context(), "local-owner", start.Handle); e != nil || s != "ScanSuccess" || exchanged != 0 {
				t.Fatal("scan without consent attempted an exchange", s, e, exchanged)
			}
			now = now.Add(3 * time.Second)
			confirm = true
			state, err := b.PollAlipanQR(t.Context(), "local-owner", start.Handle)
			if mode == "unknown-exchange" {
				if err == nil || exchanged != 1 {
					t.Fatal("unknown exchange was not isolated", exchanged, err)
				}
				b.PollAlipanQR(t.Context(), "local-owner", start.Handle)
				if exchanged != 1 || b.Status("local-owner").Connected {
					t.Fatal("unknown exchange recovered or replayed without new authorization")
				}
				return
			}
			if state != "LoginSuccess" || err != nil || exchanged != 1 || b.CancelOfficialAlipanQR("local-owner", start.Handle) {
				t.Fatal("incorrect completed approval transition", state, err)
			}
			got := b.Status("local-owner")
			if !got.Connected || !got.OfficialAlipanQR || got.Awaiting || got.AlipanGrantMillis != 0 ||
				got.Folder != "owned-folder" || len(got.OfficialAlipanReadRevision) != 64 {
				t.Fatal("wrong official read lease", got)
			}
			b.Disconnect("local-owner")
			if !b.RetireIdleOfficialAlipanQR() {
				t.Fatal("disconnected profile could not be retired")
			}
			if _, err := b.BeginAlipanQR(context.Background(), "local-owner"); !errors.Is(err, ErrScope) {
				t.Fatal("retired profile was able to generate a new QR")
			}
		})
	}
}
