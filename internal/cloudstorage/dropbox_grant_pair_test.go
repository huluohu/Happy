package cloudstorage

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"sync/atomic"
	"testing"
	"time"
)

func TestDropboxWriteGrantPairRequiresSameAccountAppAndExactRoles(t *testing.T) {
	now := time.Now()
	read := dropboxAccountGrant{token: "reader", account: "dbid:AccountA", app: "sameapp", permission: dropboxScopes, expires: now.Add(time.Minute)}
	write := dropboxAccountGrant{token: "writer", account: "dbid:AccountA", app: "sameapp", permission: "files.content.write", expires: now.Add(time.Minute)}
	if !validDropboxWritePair(read, write, now) {
		t.Fatal("valid app-folder pair rejected")
	}
	for _, bad := range []dropboxAccountGrant{
		{token: "writer", account: "dbid:AccountB", app: "sameapp", permission: "files.content.write", expires: now.Add(time.Minute)},
		{token: "writer", account: "dbid:AccountA", app: "anotherapp", permission: "files.content.write", expires: now.Add(time.Minute)},
		{token: "writer", account: "dbid:AccountA", app: "sameapp", permission: "files.content.write files.metadata.read", expires: now.Add(time.Minute)},
		{token: "reader", account: "dbid:AccountA", app: "sameapp", permission: "files.content.write", expires: now.Add(time.Minute)},
		{token: "writer", account: "dbid:AccountA", app: "sameapp", permission: "files.content.write", expires: now},
		{token: "writer", account: "", app: "sameapp", permission: "files.content.write", expires: now.Add(time.Minute)},
	} {
		if validDropboxWritePair(read, bad, now) {
			t.Fatal("unsafe write pair accepted")
		}
	}
}

func TestDropboxWriterExchangeAcceptsOnlyIndependentUserWriteConsent(t *testing.T) {
	var fields atomic.Value
	peer := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != "POST" || r.URL.Path != "/oauth2/token" || r.ParseForm() != nil || r.PostForm.Get("code_verifier") == "" {
			t.Error("invalid token exchange")
			w.WriteHeader(403)
			return
		}
		fmt.Fprintf(w, `{"access_token":"owned-second-token","token_type":"bearer","expires_in":900,%s}`, fields.Load().(string))
	}))
	defer peer.Close()
	tr := peer.Client().Transport
	writer, e := newDropboxWriteConsent("sameapp", "secret", "https://happy.test/api/cloud-storage/dropbox/write/oauth/callback", peer.URL+"/oauth2/token", tr)
	if e != nil {
		t.Fatal(e)
	}
	reader, e := newDropboxConsent("sameapp", "secret", "https://happy.test/api/cloud-storage/dropbox/oauth/callback", peer.URL+"/oauth2/token", tr)
	if e != nil {
		t.Fatal(e)
	}
	now := time.Now()
	begin := func(o *dropboxConsent) (string, *regionalConsent) {
		u, h, e := o.begin("owner", now)
		if e != nil {
			t.Fatal(e)
		}
		parsed, e := url.Parse(u)
		if e != nil {
			t.Fatal(e)
		}
		return parsed.Query().Get("state"), h
	}
	rs, rh := begin(reader)
	if _, e = writer.exchangeAccount(context.Background(), rh, "owner", rs, "code", now); e == nil {
		t.Fatal("read consent opened writer")
	}
	fields.Store(`"scope":"files.metadata.read files.content.read","account_id":"dbid:AccountA"`)
	read, e := reader.exchangeAccount(context.Background(), rh, "owner", rs, "code", now)
	if e != nil {
		t.Fatal(e)
	}
	// The fixture uses the same opaque token literal; use a distinct owned read
	// value for the pairing assertion, then separately check the parsed fields.
	if read.account != "dbid:AccountA" || read.app != "sameapp" {
		t.Fatal("account not taken from provider exchange")
	}
	read.token = "first-owned-read-token"
	for _, data := range []string{
		`"scope":"files.content.write files.metadata.read","account_id":"dbid:AccountA"`,
		`"scope":"files.content.write"`,
		`"scope":"files.content.write","account_id":"dbid:AccountA","team_id":"dbtid:Example"`,
	} {
		fields.Store(data)
		state, h := begin(writer)
		if _, e = writer.exchangeAccount(context.Background(), h, "owner", state, "code", now); e == nil {
			t.Fatal("ineligible writer grant accepted")
		}
	}
	fields.Store(`"scope":"files.content.write","account_id":"dbid:AccountA"`)
	state, h := begin(writer)
	grant, e := writer.exchangeAccount(context.Background(), h, "owner", state, "code", now)
	if e != nil || !validDropboxWritePair(read, grant, now) {
		t.Fatal("valid paired account unavailable", e)
	}
}
