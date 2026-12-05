package server

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"testing"
	"time"

	"happy.local/happy/internal/core"
	"happy.local/happy/internal/identity"
)

func textAPISpec(t *testing.T) core.Spec {
	t.Helper()
	return core.Spec{Name: "allowed", Kind: "http", Listen: transferAPIAddress(t), HTTPAction: "text", HTTPText: &core.HTTPTextResponse{Version: "constant-v1", Status: 200, Body: "synthetic-constant-世界\n\t<& literal ${value}\n"}}
}
func textAPIState(t *testing.T, s *Server, c *http.Cookie) core.State {
	t.Helper()
	w := request(s, "GET", "/api/state", "", c)
	if w.Code != 200 {
		t.Fatal("authorized state", w.Code)
	}
	var v core.State
	if e := json.Unmarshal(w.Body.Bytes(), &v); e != nil {
		t.Fatal(e)
	}
	return v
}
func textAPIError(t *testing.T, w *httptest.ResponseRecorder, status int, code string) {
	t.Helper()
	var v struct {
		Code string `json:"code"`
	}
	if e := json.Unmarshal(w.Body.Bytes(), &v); e != nil {
		t.Fatal(e)
	}
	if w.Code != status || v.Code != code {
		t.Fatal("wrong API refusal", w.Code, w.Body.String())
	}
}
func textAPIWire(t *testing.T, s core.Spec) {
	t.Helper()
	client := &http.Client{Timeout: 3 * time.Second, Transport: &http.Transport{Proxy: nil}}
	defer client.CloseIdleConnections()
	for _, method := range []string{"GET", "HEAD"} {
		r, e := http.NewRequest(method, "http://"+s.Listen+"/literal?query=ignored", nil)
		if e != nil {
			t.Fatal(e)
		}
		res, e := client.Do(r)
		if e != nil {
			t.Fatal(e)
		}
		body, e := io.ReadAll(res.Body)
		res.Body.Close()
		want := s.HTTPText.Body
		if method == "HEAD" {
			want = ""
		}
		if e != nil || string(body) != want || res.StatusCode != s.HTTPText.Status || res.Header.Get("Content-Length") != fmt.Sprint(len(s.HTTPText.Body)) || res.Header.Get("Content-Type") != "text/plain; charset=utf-8" || res.Header.Get("Cache-Control") != "no-store" || res.Header.Get("X-Content-Type-Options") != "nosniff" {
			t.Fatal("API-created listener representation differs", e)
		}
	}
}

// Removal of enrollment admission, cancellation, approval binding, or stop-first
// policy gates must break this route-level lifecycle. Native account enrollment
// is a separate prerequisite; enrolledFixture supplies a synthetic enrolled codec
// image and does not claim to execute the native custody workflow.
func TestHTTPTextManagementJourney(t *testing.T) {
	t.Run("authorized-bootstrap-refusal", func(t *testing.T) {
		s := setup(t)
		c := login(t, s)
		before := request(s, "GET", "/api/state", "", c).Body.String()
		spec := textAPISpec(t)
		raw, e := json.Marshal(spec)
		if e != nil {
			t.Fatal(e)
		}
		textAPIError(t, request(s, "POST", "/api/preview", string(raw), c), 400, "identity_uninitialized")
		if after := request(s, "GET", "/api/state", "", c).Body.String(); after != before {
			t.Fatal("bootstrap refusal changed public state")
		}
		spec.HTTPAction = ""
		spec.HTTPText = nil
		spec.Target = "127.0.0.1:19090"
		transferAPIPreview(t, s, c, spec)
	})
	t.Run("enrolled-routes", func(t *testing.T) {
		s := enrolledFixture(t)
		c := namedProfileLogin(t, s, "fixture-owner")
		spec := textAPISpec(t)
		initial := transferAPIExecute(t, s, c, transferAPIPreview(t, s, c, spec), "create-disabled")
		if initial.Status != "succeeded" {
			t.Fatal("disabled creation failed")
		}
		before := textAPIState(t, s, c)
		spec.Enabled = true
		cancelled := transferAPIPreview(t, s, c, spec)
		w := request(s, "POST", "/api/cancel", fmt.Sprintf(`{"planId":%q}`, cancelled.ID), c)
		if w.Code != 200 {
			t.Fatal("cancel", w.Code)
		}
		after := textAPIState(t, s, c)
		if before.Version != after.Version || len(before.Jobs) != len(after.Jobs) {
			t.Fatal("cancel mutated durable configuration")
		}
		textAPIError(t, request(s, "POST", "/api/execute", fmt.Sprintf(`{"planId":%q,"key":"cancelled-key","confirm":true}`, cancelled.ID), c), 400, "cancelled")
		enabled := transferAPIPreview(t, s, c, spec)
		j := transferAPIExecute(t, s, c, enabled, "enable-text")
		textAPIWire(t, spec)
		retry := transferAPIExecute(t, s, c, enabled, "enable-text")
		if !reflect.DeepEqual(retry, j) {
			t.Fatal("original receipt replaced")
		}
		changed := spec
		policy := *spec.HTTPText
		changed.HTTPText = &policy
		changed.HTTPText.Body = "different-body-PRIVATE_SENTINEL\n"
		raw, e := json.Marshal(changed)
		if e != nil {
			t.Fatal(e)
		}
		w = request(s, "POST", "/api/preview", string(raw), c)
		if w.Code != 400 || strings.Contains(w.Body.String(), "PRIVATE_SENTINEL") {
			t.Fatal("active edit admitted or body leaked", w.Code)
		}
		spec.Enabled = false
		transferAPIExecute(t, s, c, transferAPIPreview(t, s, c, spec), "stop-text")
		spec.HTTPText = &core.HTTPTextResponse{Version: "constant-v1", Status: 503, Body: "replacement-LF-世界\n\t\n"}
		edit := transferAPIPreview(t, s, c, spec)
		textAPIError(t, request(s, "POST", "/api/execute", fmt.Sprintf(`{"planId":%q,"key":"enable-text","confirm":true}`, edit.ID), c), 409, "idempotency_conflict")
		transferAPIExecute(t, s, c, edit, "edit-text")
		spec.Enabled = true
		transferAPIExecute(t, s, c, transferAPIPreview(t, s, c, spec), "restart-text")
		textAPIWire(t, spec)
		state := textAPIState(t, s, c)
		if state.Services[0].HTTPText.Body != spec.HTTPText.Body {
			t.Fatal("authorized editor state lost exact LF bytes")
		}
		metadata, e := json.Marshal(struct {
			Jobs  []core.Job
			Audit []core.Audit
		}{state.Jobs, state.Audit})
		if e != nil || bytes.Contains(metadata, []byte("replacement-LF")) || bytes.Contains(metadata, []byte("synthetic-constant")) {
			t.Fatal("raw body entered receipts or audit", e)
		}
	})
}
func TestHTTPTextManagementStrictJSON(t *testing.T) {
	s := enrolledFixture(t)
	c := namedProfileLogin(t, s, "fixture-owner")
	spec := textAPISpec(t)
	spec.HTTPText.Body = ""
	base, e := json.Marshal(spec)
	if e != nil {
		t.Fatal(e)
	}
	valid := `{"version":"constant-v1","status":200,"body":""}`
	invalid := []string{`null`, `{}`, `[]`, `{"version":"constant-v1","status":200}`, `{"version":"constant-v1","status":200,"body":"\ud800"}`, `{"version":"constant-v1","status":200,"body":"\udc00"}`, `{"version":"constant-v1","status":200,"body":"api-private\r"}`, `{"version":"constant-v1","status":200,"body":"api-private\r\n"}`}
	for _, key := range []string{"version", "status", "body"} {
		var fields map[string]json.RawMessage
		json.Unmarshal([]byte(valid), &fields)
		part := `"` + key + `":` + string(fields[key])
		invalid = append(invalid, strings.Replace(valid, part, part+","+part, 1), strings.Replace(valid, `"`+key+`"`, `"`+strings.ToUpper(key[:1])+key[1:]+`"`, 1), strings.Replace(valid, part, `"`+key+`":null`, 1))
	}
	invalid = append(invalid, strings.Replace(valid, "200", "2e2", 1), strings.Replace(valid, "}", `,"extra":true}`, 1), strings.Replace(valid, `"body":""`, `"body":"`+strings.Repeat("x", 8193)+`"`, 1))
	for i, tc := range []struct{ wire, want string }{{`\ud83d\ude42`, "🙂"}, {`\ufffd`, "�"}} {
		unicodeSpec := textAPISpec(t)
		unicodeSpec.Name = fmt.Sprintf("unicode-%d", i)
		unicodeSpec.Enabled = true
		unicodeSpec.HTTPText.Body = ""
		encoded, e := json.Marshal(unicodeSpec)
		if e != nil {
			t.Fatal(e)
		}
		payload := strings.Replace(string(encoded), `"body":""`, `"body":"`+tc.wire+`"`, 1)
		w := request(s, "POST", "/api/preview", payload, c)
		if w.Code != 200 {
			t.Fatal("valid Unicode rejected", w.Code)
		}
		var plan core.Plan
		if e = json.Unmarshal(w.Body.Bytes(), &plan); e != nil || plan.After.HTTPText.Body != tc.want {
			t.Fatal("Unicode meaning changed", e)
		}
		transferAPIExecute(t, s, c, plan, fmt.Sprintf("unicode-key-%d", i))
		unicodeSpec.HTTPText.Body = tc.want
		textAPIWire(t, unicodeSpec)
	}
	before := textAPIState(t, s, c)
	for i, policy := range invalid {
		t.Run(fmt.Sprint(i), func(t *testing.T) {
			raw := strings.Replace(string(base), valid, policy, 1)
			if raw == string(base) {
				t.Fatal("invalid replacement fixture")
			}
			w := request(s, "POST", "/api/preview", raw, c)
			if w.Code != 400 || strings.Contains(w.Body.String(), "api-private") {
				t.Fatal("strict policy accepted/reflected", w.Code)
			}
		})
	}
	oversized := string(base) + strings.Repeat(" ", 65536)
	if w := request(s, "POST", "/api/preview", oversized, c); w.Code != 400 && w.Code != 413 {
		t.Fatal("64KiB ingress expanded", w.Code)
	}
	after := textAPIState(t, s, c)
	if after.Version != before.Version || len(after.Jobs) != len(before.Jobs) {
		t.Fatal("invalid JSON mutated durable state")
	}
	spec.HTTPText.Body = "api-private\n"
	spec.Enabled = true
	transferAPIExecute(t, s, c, transferAPIPreview(t, s, c, spec), "lf-exact")
	textAPIWire(t, spec)
}
func TestHTTPTextManagementObjectAndSession(t *testing.T) {
	s := enrolledFixture(t, identity.Account{Username: "operator", DisplayName: "Scoped", Role: "owner", Scoped: true, ServiceNames: []string{"allowed"}})
	c := namedProfileLogin(t, s, "operator")
	spec := textAPISpec(t)
	spec.Name = "outside"
	raw, e := json.Marshal(spec)
	if e != nil {
		t.Fatal(e)
	}
	textAPIError(t, request(s, "POST", "/api/preview", string(raw), c), 403, "forbidden")
	operator := c
	c = namedProfileLogin(t, s, "fixture-owner")
	outside := transferAPIPreview(t, s, c, spec)
	textAPIError(t, request(s, "POST", "/api/execute", fmt.Sprintf(`{"planId":%q,"key":"outside-execute","confirm":true}`, outside.ID), operator), 403, "forbidden")
	spec.Name = "allowed"
	plan := transferAPIPreview(t, s, c, spec)
	request(s, "POST", "/api/logout", `{}`, c)
	textAPIError(t, request(s, "POST", "/api/execute", fmt.Sprintf(`{"planId":%q,"key":"old-session","confirm":true}`, plan.ID), c), 401, "unauthorized")
	fresh := namedProfileLogin(t, s, "fixture-owner")
	textAPIError(t, request(s, "POST", "/api/execute", fmt.Sprintf(`{"planId":%q,"key":"new-session","confirm":true}`, plan.ID), fresh), 400, "plan_missing")
}
func TestHTTPTextManagementSentExecuteTimeout(t *testing.T) {
	s := enrolledFixture(t)
	c := namedProfileLogin(t, s, "fixture-owner")
	spec := textAPISpec(t)
	plan := transferAPIPreview(t, s, c, spec)
	completed := make(chan core.Job, 1)
	release := make(chan struct{})
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		out := httptest.NewRecorder()
		s.ServeHTTP(out, r)
		var j core.Job
		if out.Code == 200 && json.Unmarshal(out.Body.Bytes(), &j) == nil {
			completed <- j
		}
		<-release
		w.WriteHeader(out.Code)
		w.Write(out.Body.Bytes())
	}))
	defer func() { close(release); ts.Close() }()
	client := &http.Client{Timeout: 150 * time.Millisecond}
	defer client.CloseIdleConnections()
	r, e := http.NewRequest("POST", ts.URL+"/api/execute", strings.NewReader(fmt.Sprintf(`{"planId":%q,"key":"lost-response","confirm":true}`, plan.ID)))
	if e != nil {
		t.Fatal(e)
	}
	r.Host = "127.0.0.1:16666"
	r.Header.Set("Origin", "http://127.0.0.1:16666")
	r.Header.Set("Content-Type", "application/json")
	r.AddCookie(c)
	res, e := client.Do(r)
	if res != nil {
		res.Body.Close()
	}
	if e == nil {
		t.Fatal("response was not timed out")
	}
	var original core.Job
	select {
	case original = <-completed:
	case <-time.After(time.Second):
		t.Fatal("no committed result before lost response")
	}
	before := textAPIState(t, s, c)
	replay := transferAPIExecute(t, s, c, plan, "lost-response")
	after := textAPIState(t, s, c)
	if !reflect.DeepEqual(replay, original) || replay.Status != "succeeded" || before.Version != after.Version || len(before.Jobs) != len(after.Jobs) {
		t.Fatal("lost response replayed execution")
	}
}

// This staged route proof is independent from TLS/native private custody.
func TestHTTPTextManagementStagedAuth(t *testing.T) {
	s := credentialServer(t)
	c := namedProfileLogin(t, s, "fixture-owner")
	spec := textAPISpec(t)
	spec.Name = "business"
	spec.Enabled = true
	spec.HTTPAuth = &core.BusinessAuthPolicy{Version: "rebuild-v1", Mode: "basic"}
	stage := httpUsersStage(t, s, c, httpUsersBody(1))
	plan := httpUsersPreview(t, s, c, spec, stage.ID)
	if plan.BusinessAuthUserCount != 1 || plan.After.HTTPText.Body != spec.HTTPText.Body {
		t.Fatal("staged text approval changed content")
	}
	transferAPIExecute(t, s, c, plan, "staged-text")
	client := &http.Client{Timeout: time.Second, Transport: &http.Transport{Proxy: nil}}
	defer client.CloseIdleConnections()
	res, e := client.Get("http://" + spec.Listen + "/")
	if e != nil {
		t.Fatal(e)
	}
	body, e := io.ReadAll(res.Body)
	res.Body.Close()
	if e != nil || res.StatusCode != 426 || bytes.Contains(body, []byte(spec.HTTPText.Body)) {
		t.Fatal("staged auth exposed text on plaintext", e)
	}
}
