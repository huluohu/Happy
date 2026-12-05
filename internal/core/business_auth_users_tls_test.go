package core

import (
	"encoding/base64"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"reflect"
	"testing"
)

// These fixtures cross the real identity, certificate, provider/material,
// approval and shared-listener boundaries. Private maps are observed, not used
// to manufacture authority. Every client validates the chain and business.test.
func usersTLSFixture(t *testing.T, kind, mode string) *visitorReturnGatewayFixture {
	t.Helper()
	v := newVisitorReturnGatewayFixture(t, kind)
	stopped := copySpec(v.s)
	stopped.Enabled = false
	v.s = v.commit(t, stopped)
	v.s.HTTPAuth.Mode = mode
	v.s.HTTPAuth.ExcludedPaths = []string{"/site/public"}
	if kind != "static" {
		v.s.HTTPTransfer = transferPolicyFixture()
	} else {
		v.commit(t, Spec{Name: "schema17-transfer", Kind: "http", Listen: freeAddress(t), Target: returnTLSUpstream(t, &returnWireRecorder{}, 8), HTTPTransfer: transferPolicyFixture()})
	}
	if kind == "static" {
		dir := filepath.Join(filepath.Dir(v.g.path), "sites", "return-gateway-site", "public")
		if e := os.MkdirAll(dir, 0700); e != nil {
			t.Fatal(e)
		}
		if e := os.WriteFile(filepath.Join(dir, "file.txt"), []byte(returnTLSAsset), 0600); e != nil {
			t.Fatal(e)
		}
	}
	v.s = v.commit(t, v.s)
	v.s.Enabled = true
	usersTLSApprove(t, v, usersTLSPair())
	return v
}
func usersTLSPair() []BusinessAuthUserInput {
	return []BusinessAuthUserInput{{"first-visitor", usersSecret}, {"second-visitor", secondUsersSecret}}
}
func usersTLSApprove(t *testing.T, v *visitorReturnGatewayFixture, users []BusinessAuthUserInput) (Plan, Job) {
	t.Helper()
	plan := userPlan(t, v.g, v.p, v.s, users)
	job, e := v.g.Execute(v.p, plan.ID, NewID())
	if e != nil || job.Status != "succeeded" {
		t.Fatal("complete credential approval", job, e)
	}
	v.s = plan.After
	v.artifacts = append(v.artifacts, plan, job)
	return plan, job
}
func usersTLSHeaders(user BusinessAuthUserInput) http.Header {
	return http.Header{"Authorization": {"Basic " + base64.StdEncoding.EncodeToString([]byte(user.Username+":"+user.Password))}}
}
func usersTLSForm(t *testing.T, v *visitorReturnGatewayFixture, c *http.Client, target string) (string, url.Values, string) {
	t.Helper()
	path := "/site/.happy-auth/login"
	if target != "" {
		res, body := visitorTLSCall(t, c, v.s.HTTPHost, "GET", target, nil, nil)
		visitorTLSStatus(t, res, body, 401, "required")
		path, _ = returnIntentLink(t, body)
	}
	res, body := visitorTLSCall(t, c, v.s.HTTPHost, "GET", path, nil, nil)
	visitorTLSStatus(t, res, body, 200, "login")
	action, form := returnNativeForm(t, body, "login", "auth-form")
	return action, form, path
}
func usersTLSLogin(t *testing.T, v *visitorReturnGatewayFixture, c *http.Client, user BusinessAuthUserInput, target string) {
	t.Helper()
	action, form, _ := usersTLSForm(t, v, c, target)
	form.Set("username", user.Username)
	form.Set("password", user.Password)
	res, body := visitorTLSCall(t, c, v.s.HTTPHost, "POST", action, form, nil)
	visitorTLSStatus(t, res, body, 303, "")
	want := target
	if want == "" {
		want = "/site/"
	}
	if res.Header.Get("Location") != want {
		t.Fatal("exact return target changed")
	}
	visitorTLSCookie(t, res, "/site", false)
}
func usersTLSTrust(t *testing.T, res *http.Response) {
	t.Helper()
	if res.TLS == nil || len(res.TLS.VerifiedChains) == 0 || res.TLS.ServerName != "business.test" {
		t.Fatal("unverified TLS chain or hostname")
	}
}

// Wrong selection, unknown fallback success, credential forwarding, cache
// leakage, return-query rewriting or shared-cookie logout all break this test.
func TestBusinessAuthUsersTrustedTLSModes(t *testing.T) {
	for _, kind := range []string{"single", "static"} {
		for _, mode := range []string{"basic", "session"} {
			t.Run(kind+"/"+mode, func(t *testing.T) {
				v := usersTLSFixture(t, kind, mode)
				users := usersTLSPair()
				target := "/site/deep/report.txt?" + returnTLSQuery
				clients := []*http.Client{returnTrustedClient(t, v.cert, v.s.Listen), returnTrustedClient(t, v.cert, v.s.Listen)}
				for i, user := range users {
					var h http.Header
					if mode == "session" {
						usersTLSLogin(t, v, clients[i], user, target)
					} else {
						h = usersTLSHeaders(user)
					}
					res, body := visitorTLSCall(t, clients[i], v.s.HTTPHost, "GET", target, nil, h)
					usersTLSTrust(t, res)
					if res.StatusCode != 200 || body != returnTLSAsset {
						t.Fatal("member could not read target", res.StatusCode)
					}
				}
				if kind == "single" {
					records := v.upstream.all()
					if len(records) != 2 {
						t.Fatal("target dispatch count", len(records))
					}
					for _, r := range records {
						if r.Method != "GET" || r.Path != "/deep/report.txt" || r.Query != returnTLSQuery || r.Authorization != "" || r.Cookie != "" {
							t.Fatal("target or credential forwarding changed")
						}
					}
				}
				var denial string
				var denialHeaders http.Header
				for i, bad := range []BusinessAuthUserInput{{users[0].Username, "wrong synthetic phrase"}, {users[1].Username, "wrong synthetic phrase"}, {users[0].Username, users[1].Password}, {users[1].Username, users[0].Password}, {"unknown-visitor", users[0].Password}, {"unknown-visitor", users[1].Password}} {
					// A real successful proof resets the source limiter, never a map mutation.
					reset := returnTrustedClient(t, v.cert, v.s.Listen)
					if mode == "session" {
						usersTLSLogin(t, v, reset, users[0], "")
					} else {
						res, _ := visitorTLSCall(t, reset, v.s.HTTPHost, "GET", target, nil, usersTLSHeaders(users[0]))
						if res.StatusCode != 200 {
							t.Fatal("limiter reset")
						}
					}
					before := len(v.upstream.all())
					c := returnTrustedClient(t, v.cert, v.s.Listen)
					method, path, form, h := "GET", target, url.Values(nil), usersTLSHeaders(bad)
					if mode == "session" {
						path, form, _ = usersTLSForm(t, v, c, "")
						method = "POST"
						form.Set("username", bad.Username)
						form.Set("password", bad.Password)
						h = nil
					}
					if h == nil {
						h = http.Header{}
					}
					h.Set("Accept", "application/json")
					res, body := visitorTLSCall(t, c, v.s.HTTPHost, method, path, form, h)
					usersTLSTrust(t, res)
					if res.StatusCode != 401 || len(res.Cookies()) != 0 || len(v.upstream.all()) != before {
						t.Fatal("bad or unknown credential gained authority", res.StatusCode)
					}
					headers := res.Header.Clone()
					headers.Del("Date")
					if i == 0 {
						denial = body
						denialHeaders = headers
					} else if body != denial || !reflect.DeepEqual(headers, denialHeaders) {
						t.Fatal("public denial reveals membership")
					}
				}
				anonymous := returnTrustedClient(t, v.cert, v.s.Listen)
				res, body := visitorTLSCall(t, anonymous, v.s.HTTPHost, "GET", "/site/public/file.txt", nil, nil)
				if res.StatusCode != 200 || body != returnTLSAsset {
					t.Fatal("excluded route failed", res.StatusCode)
				}
				if mode == "session" {
					res, body = visitorTLSCall(t, clients[0], v.s.HTTPHost, "GET", "/site/.happy-auth/login", nil, nil)
					visitorTLSStatus(t, res, body, 200, "session")
					action, form := returnNativeForm(t, body, "session", "auth-form")
					res, body = visitorTLSCall(t, clients[0], v.s.HTTPHost, "POST", action, form, nil)
					visitorTLSStatus(t, res, body, 303, "")
					res, body = visitorTLSCall(t, clients[0], v.s.HTTPHost, "GET", target, nil, nil)
					visitorTLSStatus(t, res, body, 401, "required")
					res, body = visitorTLSCall(t, clients[1], v.s.HTTPHost, "GET", target, nil, nil)
					if res.StatusCode != 200 || body != returnTLSAsset {
						t.Fatal("one logout revoked the other jar")
					}
				}
				v.g.RevokeAccountSession(v.p)
				h := usersTLSHeaders(users[1])
				if mode == "session" {
					h = nil
				}
				res, body = visitorTLSCall(t, clients[1], v.s.HTTPHost, "GET", target, nil, h)
				if res.StatusCode != 200 || body != returnTLSAsset {
					t.Fatal("management logout revoked committed grant")
				}
				t.Logf("verified TLS %s/%s: two independent credentials; six equal denials with zero target dispatch; exact query; excluded no-store; logout isolated", kind, mode)
			})
		}
	}
}
