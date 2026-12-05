package onedrive

import (
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"
)

func TestPairedOneDriveConsentPreservesLeastPrivilegeAndSignedAccount(t *testing.T) {
	key, e := rsa.GenerateKey(rand.Reader, 2048)
	if e != nil {
		t.Fatal(e)
	}
	enc := base64.RawURLEncoding
	const issuer = "https://login.microsoftonline.com/9188040d-6c67-4c5b-b112-36a304b66dad/v2.0"
	const tenant = "9188040d-6c67-4c5b-b112-36a304b66dad"
	const object = "31b6d406-caf5-4e19-aa17-d881803807aa"
	const callback = "https://happy.example.test/api/onedrive/upload/oauth/callback"
	for _, mode := range []string{"verified-cross-app", "extra-write-on-read", "mismatched-account", "wrong-key-issuer", "wrong-id-nonce", "wrong-audience", "alien-tenant", "invalid-access-binding"} {
		t.Run(mode, func(t *testing.T) {
			challenges := map[string]url.Values{}
			provider := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				switch r.URL.Path {
				case "/consumers/discovery/v2.0/keys":
					if r.Method != "GET" || r.Header.Get("Authorization") != "" || r.Header.Get("Cookie") != "" {
						t.Error("unexpected JWKS headers")
					}
					ki := issuer
					if mode == "wrong-key-issuer" {
						ki = "https://login.microsoftonline.com/736d8058-fc30-4b6a-ad6b-59cd7dda81d0/v2.0"
					}
					_ = json.NewEncoder(w).Encode(map[string]any{"keys": []any{map[string]string{"kid": "fixture-key", "use": "sig", "alg": "RS256", "kty": "RSA", "issuer": ki, "n": enc.EncodeToString(key.N.Bytes()), "e": "AQAB"}}})
				case "/consumers/oauth2/v2.0/token":
					if e := r.ParseForm(); e != nil {
						t.Error(e)
						w.WriteHeader(400)
						return
					}
					app := r.Form.Get("client_id")
					q := challenges[app]
					s := sha256.Sum256([]byte(r.Form.Get("code_verifier")))
					write := app == "upload-app"
					scope := "Files.Read"
					if write {
						scope = "Files.ReadWrite"
					}
					if r.Method != "POST" || q == nil || r.Form.Get("client_secret") != app+"-secret" || r.Form.Get("redirect_uri") != callback || r.Form.Get("scope") != "openid profile "+scope || enc.EncodeToString(s[:]) != q.Get("code_challenge") {
						t.Error("bad paired grant request")
						w.WriteHeader(403)
						return
					}
					now := time.Now().Unix()
					oid := object
					if mode == "mismatched-account" && write {
						oid = "c07ca034-1c4a-4c0e-b702-93db275df228"
					}
					nonce := q.Get("nonce")
					if mode == "wrong-id-nonce" && write {
						nonce = strings.Repeat("k", 43)
					}
					aud := app
					if mode == "wrong-audience" && write {
						aud = "read-app"
					}
					tid := tenant
					if mode == "alien-tenant" && write {
						tid = "22941b83-dc4b-403d-9b66-9a18e43f24ec"
					}
					access := app + "-opaque-token"
					h := sha256.Sum256([]byte(access))
					ah := enc.EncodeToString(h[:16])
					if mode == "invalid-access-binding" && write {
						ah = "incorrect"
					}
					claims := map[string]any{"iss": issuer, "tid": tid, "oid": oid, "sub": app + "-different-pairwise-sub", "aud": aud, "nonce": nonce, "iat": now - 1, "exp": now + 1000, "ver": "2.0", "at_hash": ah}
					raw, _ := json.Marshal(claims)
					p := enc.EncodeToString([]byte(`{"alg":"RS256","typ":"JWT","kid":"fixture-key"}`)) + "." + enc.EncodeToString(raw)
					digest := sha256.Sum256([]byte(p))
					sig, e := rsa.SignPKCS1v15(rand.Reader, key, crypto.SHA256, digest[:])
					if e != nil {
						t.Error(e)
						return
					}
					if mode == "extra-write-on-read" && !write {
						scope += " Files.ReadWrite"
					}
					_ = json.NewEncoder(w).Encode(map[string]any{"token_type": "Bearer", "scope": "openid profile " + scope, "expires_in": 3600, "access_token": access, "id_token": p + "." + enc.EncodeToString(sig)})
				default:
					t.Error("unexpected paired OAuth route")
					w.WriteHeader(404)
				}
			}))
			defer provider.Close()
			begin := func(app string, write bool) (*pairedConsent, string) {
				o, e := newPairedOAuth(provider.URL+"/consumers/oauth2/v2.0", provider.URL+"/consumers/discovery/v2.0/keys", app, app+"-secret", callback, write, provider.Client().Transport)
				if e != nil {
					t.Fatal(e)
				}
				consent, e := o.begin("original-owner-session")
				if e != nil {
					t.Fatal(e)
				}
				u, _ := url.Parse(consent.URL)
				q := u.Query()
				if len(q.Get("nonce")) != 43 || q.Get("code_challenge_method") != "S256" || strings.Contains(consent.URL, "-secret") {
					t.Fatal("paired authorization omitted binding")
				}
				challenges[app] = q
				return consent, q.Get("state")
			}
			read, state := begin("read-app", false)
			r, e := read.exchange(context.Background(), "original-owner-session", state, "read-code")
			if mode == "extra-write-on-read" || mode == "wrong-key-issuer" {
				if e == nil {
					t.Fatal("untrusted read grant became usable")
				}
				return
			}
			if e != nil {
				t.Fatal(e)
			}
			write, state := begin("upload-app", true)
			w, e := write.exchange(context.Background(), "original-owner-session", state, "write-code")
			if mode == "wrong-id-nonce" || mode == "wrong-audience" || mode == "alien-tenant" || mode == "invalid-access-binding" {
				if e == nil {
					t.Fatal("untrusted write grant became usable")
				}
				return
			}
			if e != nil {
				t.Fatal(e)
			}
			matched, e := bindPairedGrants(r, w)
			if mode == "mismatched-account" {
				if e == nil {
					t.Fatal("different account was paired")
				}
				return
			}
			if e != nil || matched.read != "read-app-opaque-token" || matched.write != "upload-app-opaque-token" || !strings.HasPrefix(fmt.Sprintf("%v", matched), "[private") {
				t.Fatalf("valid separate clients were not safely paired")
			}
		})
	}
}
