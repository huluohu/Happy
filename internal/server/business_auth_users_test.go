package server

import (
	"context"
	"crypto/rand"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"happy.local/happy/internal/core"
	"happy.local/happy/internal/identity"
)

const httpUsersPassword = "independent business synthetic phrase"

func httpUsersBody(n int) string {
	rows := make([]string, n)
	for i := range rows {
		rows[i] = fmt.Sprintf(`{"username":"private-guest-%d","password":%q}`, i, httpUsersPassword)
	}
	return `{"service":"business","users":[` + strings.Join(rows, ",") + `]}`
}

func httpUsersStage(t *testing.T, s *Server, cookie *http.Cookie, body string) core.BusinessAuthStage {
	t.Helper()
	w := request(s, "POST", "/api/http/auth/stage", body, cookie)
	if w.Code != 200 {
		t.Fatal("stage", w.Code, w.Body.String())
	}
	var stage core.BusinessAuthStage
	if e := json.Unmarshal(w.Body.Bytes(), &stage); e != nil || stage.ID == "" || stage.Expires.IsZero() {
		t.Fatal("invalid stage response", e)
	}
	var fields map[string]json.RawMessage
	if e := json.Unmarshal(w.Body.Bytes(), &fields); e != nil || len(fields) != 2 || fields["id"] == nil || fields["expires"] == nil {
		t.Fatal("stage response changed")
	}
	for _, secret := range []string{"private-guest", "username", "password", "users", httpUsersPassword} {
		if strings.Contains(w.Body.String(), secret) {
			t.Fatal("stage disclosed input")
		}
	}
	return stage
}

func httpUsersSpec(t *testing.T) core.Spec {
	t.Helper()
	// Only synthetic loopback targets are used for actual approval preflight.
	spec := transferAPISpec(t)
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(204) }))
	t.Cleanup(up.Close)
	spec.Target = strings.TrimPrefix(up.URL, "http://")
	spec.Name = "business"
	spec.HTTPAuth = &core.BusinessAuthPolicy{Version: "rebuild-v1", Mode: "basic"}
	return spec
}

func httpUsersPreview(t *testing.T, s *Server, cookie *http.Cookie, spec core.Spec, id string) core.Plan {
	t.Helper()
	raw, _ := json.Marshal(struct {
		Spec    core.Spec `json:"spec"`
		StageID string    `json:"stageId"`
	}{spec, id})
	w := request(s, "POST", "/api/http/auth/preview", string(raw), cookie)
	if w.Code != 200 {
		t.Fatal("preview", w.Code, w.Body.String())
	}
	var plan core.Plan
	if e := json.Unmarshal(w.Body.Bytes(), &plan); e != nil || plan.ID == "" {
		t.Fatal("invalid plan", e)
	}
	for _, secret := range []string{"private-guest", httpUsersPassword, "username", "password", "users", "$argon2id$"} {
		if strings.Contains(w.Body.String(), secret) {
			t.Fatal("plan disclosed inventory")
		}
	}
	return plan
}

// Admitting a missing/mixed/aliased field or decoding a ninth member breaks
// these assertions. The nil gateway is a tripwire: malformed input cannot enter
// the core or invoke its credential derivation, not merely fail core admission.
func TestBusinessAuthUsersHTTPStrictUnion(t *testing.T) {
	singleton := `{"service":"business","username":"private-guest","password":"independent business synthetic phrase"}`
	for _, tc := range []struct {
		name, body string
		count      int
	}{
		{"legacy", singleton, 1}, {"one", httpUsersBody(1), 1}, {"eight", httpUsersBody(8), 8},
		{"root-order", `{"users":[{"password":"independent business synthetic phrase","username":"private-guest"}],"service":"business"}`, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := credentialServer(t)
			c := namedProfileLogin(t, s, "fixture-owner")
			stage := httpUsersStage(t, s, c, tc.body)
			spec := httpUsersSpec(t)
			spec.Enabled = true
			plan := httpUsersPreview(t, s, c, spec, stage.ID)
			if plan.BusinessAuthUserCount != tc.count {
				t.Fatal("incorrect stage count", plan.BusinessAuthUserCount)
			}
		})
	}
	one := httpUsersBody(1)
	cases := []struct{ name, body string }{
		{"empty", `{"service":"business","users":[]}`}, {"nine", httpUsersBody(9)},
		{"null-users", `{"service":"business","users":null}`}, {"missing-users", `{"service":"business"}`},
		{"missing-service", strings.Replace(one, `"service":"business",`, "", 1)},
		{"missing-legacy-username", `{"service":"business","password":"independent business synthetic phrase"}`},
		{"missing-legacy-password", `{"service":"business","username":"private-guest"}`},
		{"mixed-null", strings.Replace(one, `"users":`, `"username":null,"users":`, 1)},
		{"mixed-empty", strings.Replace(one, `"users":`, `"password":"","users":`, 1)},
		{"mixed-full", strings.TrimSuffix(singleton, "}") + `,"users":[]}`},
		{"root-duplicate", strings.Replace(one, `"service":`, `"service":"business","service":`, 1)},
		{"users-duplicate", strings.TrimSuffix(one, "}") + `,"users":[]}`},
		{"root-escaped-duplicate", strings.Replace(one, `"service":`, `"ser\u0076ice":"business","service":`, 1)},
		{"root-alias", strings.Replace(one, `"service":`, `"Service":`, 1)},
		{"users-alias", strings.Replace(one, `"users":`, `"Users":`, 1)},
		{"root-unknown", strings.TrimSuffix(one, "}") + `,"businessAuthUserCount":1}`},
		{"member-duplicate", strings.Replace(one, `"username":`, `"username":"private-guest","username":`, 1)},
		{"member-escaped-duplicate", strings.Replace(one, `"password":`, `"pass\u0077ord":"secret","password":`, 1)},
		{"member-alias", strings.Replace(one, `"password":`, `"Password":`, 1)},
		{"member-unknown", strings.Replace(one, `"password":`, `"extra":false,"password":`, 1)},
		{"member-missing-password", `{"service":"business","users":[{"username":"private-guest"}]}`},
		{"member-missing-username", `{"service":"business","users":[{"password":"independent business synthetic phrase"}]}`},
		{"member-null", `{"service":"business","users":[null]}`},
		{"member-array", `{"service":"business","users":[[]]}`},
		{"users-object", `{"service":"business","users":{}}`},
		{"users-string", `{"service":"business","users":"secret"}`},
		{"null-service", strings.Replace(one, `"business"`, `null`, 1)},
		{"numeric-service", strings.Replace(one, `"business"`, `1`, 1)},
		{"null-username", strings.Replace(one, `"private-guest-0"`, `null`, 1)},
		{"object-username", strings.Replace(one, `"private-guest-0"`, `{}`, 1)},
		{"bool-password", strings.Replace(one, `"independent business synthetic phrase"`, `true`, 1)},
		{"null-password", strings.Replace(one, `"independent business synthetic phrase"`, `null`, 1)},
		{"legacy-null", strings.Replace(singleton, `"private-guest"`, `null`, 1)},
		{"root-null", `null`}, {"root-array", `[]`}, {"root-string", `"secret"`},
		{"trailing-json", one + `{}`}, {"trailing-garbage", one + `secret`},
		{"truncated", strings.TrimSuffix(one, "}")},
		{"deep-nesting", `{"service":"business","users":[` + strings.Repeat("[", 512) + `0` + strings.Repeat("]", 512) + `]}`},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			defer func() {
				if recover() != nil {
					t.Error("malformed input reached core")
				}
			}()
			s := &Server{} // no core exists, so zero core/derivation calls
			r := httptest.NewRequest("POST", "/api/http/auth/stage", strings.NewReader(tc.body))
			r.Header.Set("Content-Type", "application/json")
			w := httptest.NewRecorder()
			s.businessAuth(w, r, core.Principal{})
			if w.Code != 400 || strings.Contains(w.Body.String(), "private-guest") || strings.Contains(w.Body.String(), "secret") || strings.Contains(w.Body.String(), httpUsersPassword) {
				t.Fatal("unsafe malformed body", w.Code)
			}
		})
	}
}

func TestBusinessAuthUsersHTTPBoundsAndEscapes(t *testing.T) {
	s := credentialServer(t)
	c := namedProfileLogin(t, s, "fixture-owner")
	// All characters are escaped. Each username is exactly 64 UTF-8 bytes;
	// each password is exactly 1024 input bytes and 128 NFC codepoints (112
	// decomposed Hangul syllables plus 16 ASCII characters).
	row := `{"username":"` + strings.Repeat(`\u0067`, 63) + `\u003%d","password":"` + strings.Repeat(`\u1100\u1161\u11a8`, 112) + strings.Repeat(`\u0061`, 16) + `"}`
	rows := make([]string, 8)
	for i := range rows {
		rows[i] = fmt.Sprintf(row, i)
	}
	escaped := `{"service":"business","users":[` + strings.Join(rows, ",") + `]}`
	if len(escaped) <= 8192 || len(escaped) >= 65536 {
		t.Fatal("escaped fixture does not exercise new ceiling")
	}
	for _, body := range []string{escaped, `{"service":"business","users":[{"username":"private-\ud83d\ude00","password":"independent \ud83d\ude00 synthetic phrase"}]}`, httpUsersBody(1) + strings.Repeat(" ", 65536-len(httpUsersBody(1))), `{"service":"business","users":[{"username":"literal\\ud800","password":"literal backslash \\ud800 phrase"}]}`} {
		stage := httpUsersStage(t, s, c, body)
		if w := request(s, "POST", "/api/http/auth/discard", fmt.Sprintf(`{"stageId":%q}`, stage.ID), c); w.Code != 200 {
			t.Fatal(w.Code)
		}
	}
	legacy := `{"service":"business","username":"private-guest","password":"independent business synthetic phrase"}`
	httpUsersStage(t, s, c, legacy+strings.Repeat(" ", 8192-len(legacy)))
	for _, tc := range []struct {
		name, body, contentType string
		status                  int
	}{
		{"array-limit-plus-one", httpUsersBody(1) + strings.Repeat(" ", 65537-len(httpUsersBody(1))), "application/json", 400},
		{"legacy-limit-plus-one", legacy + strings.Repeat(" ", 8193-len(legacy)), "application/json", 400},
		{"legacy-users-last", strings.TrimSuffix(legacy, "}") + strings.Repeat(" ", 8300) + `,"users":[]}`, "application/json", 400},
		{"lone-high", strings.Replace(httpUsersBody(1), "private-guest-0", `private-\ud800`, 1), "application/json", 400},
		{"lone-low", strings.Replace(httpUsersBody(1), httpUsersPassword, `private \udfff phrase`, 1), "application/json", 400},
		{"split-pair", strings.Replace(httpUsersBody(1), httpUsersPassword, `private \ud83dX\ude00 phrase`, 1), "application/json", 400},
		{"invalid-utf8", strings.Replace(httpUsersBody(1), "private-guest-0", string([]byte{0xff}), 1), "application/json", 400},
		{"wrong-content-type", httpUsersBody(1), "text/plain", 415},
		{"missing-content-type", httpUsersBody(1), "", 415},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := httptest.NewRequest("POST", "/api/http/auth/stage", strings.NewReader(tc.body))
			r.Header.Set("Content-Type", tc.contentType)
			w := httptest.NewRecorder()
			(&Server{}).businessAuth(w, r, core.Principal{})
			if w.Code != tc.status || strings.Contains(w.Body.String(), httpUsersPassword) {
				t.Fatal("unsafe invalid bounds/escape", w.Code)
			}
		})
	}
	for _, body := range []string{httpUsersBody(1), legacy} {
		t.Run("context-propagated", func(t *testing.T) {
			r := httptest.NewRequest("POST", "http://127.0.0.1:16666/api/http/auth/stage", strings.NewReader(body))
			ctx, cancel := context.WithCancel(r.Context())
			cancel()
			r = r.WithContext(ctx)
			r.Header.Set("Content-Type", "application/json")
			r.Header.Set("Origin", "http://127.0.0.1:16666")
			r.AddCookie(c)
			w := httptest.NewRecorder()
			s.ServeHTTP(w, r)
			if w.Code != 400 || !strings.Contains(w.Body.String(), "business_auth_cancelled") {
				t.Fatal("request context lost", w.Code, w.Body.String())
			}
		})
	}
}

func TestBusinessAuthUsersHTTPAuthorityAndCount(t *testing.T) {
	s := credentialServer(t)
	c := namedProfileLogin(t, s, "fixture-owner")
	foreign := namedProfileLogin(t, s, "fixture-owner")
	stage := httpUsersStage(t, s, c, httpUsersBody(2))
	spec := httpUsersSpec(t)
	spec.Enabled = true
	plan := httpUsersPreview(t, s, c, spec, stage.ID)
	if plan.BusinessAuthUserCount != 2 {
		t.Fatal("wrong count")
	}
	payload := func(id string) string {
		raw, _ := json.Marshal(map[string]any{"spec": spec, "stageId": id})
		return string(raw)
	}
	if w := request(s, "POST", "/api/http/auth/preview", payload(stage.ID), foreign); w.Code == 200 {
		t.Fatal("foreign session previewed stage")
	}
	if w := request(s, "POST", "/api/execute", fmt.Sprintf(`{"planId":%q,"key":"foreign-execute","confirm":true}`, plan.ID), foreign); w.Code == 200 {
		t.Fatal("foreign session executed plan")
	}
	// The preview route accepts a stage ID; Execute accepts only its installed
	// plan ID. A stage ID, even from a valid second set, is never a plan ID.
	second := httpUsersStage(t, s, c, httpUsersBody(1))
	if w := request(s, "POST", "/api/execute", fmt.Sprintf(`{"planId":%q,"key":"stage-as-plan","confirm":true}`, second.ID), c); w.Code == 200 {
		t.Fatal("stage substituted for plan")
	}
	for _, field := range []string{`"stageId":"` + second.ID + `"`, `"businessAuthUserCount":1`, `"users":[]`} {
		w := request(s, "POST", "/api/execute", fmt.Sprintf(`{"planId":%q,"key":"cannot-swap-plan","confirm":true,%s}`, plan.ID, field), c)
		if w.Code != 400 {
			t.Fatal("caller could attach stage/count/list to Execute", w.Code)
		}
	}
	other := credentialServer(t)
	otherCookie := namedProfileLogin(t, other, "fixture-owner")
	if w := request(other, "POST", "/api/http/auth/preview", payload(second.ID), otherCookie); w.Code == 200 {
		t.Fatal("foreign gateway stage accepted")
	}
	if w := request(s, "POST", "/api/http/auth/discard", fmt.Sprintf(`{"stageId":%q}`, stage.ID), c); w.Code != 200 {
		t.Fatal(w.Code)
	}
	if w := request(s, "POST", "/api/http/auth/preview", payload(stage.ID), c); w.Code == 200 {
		t.Fatal("discarded stage previewed")
	}
	if w := request(s, "POST", "/api/execute", fmt.Sprintf(`{"planId":%q,"key":"discarded-plan","confirm":true}`, plan.ID), c); w.Code == 200 {
		t.Fatal("discarded plan executed")
	}
	// Changing durable configuration invalidates stages captured at the old version.
	plain := core.Spec{Name: "unrelated", Kind: "tcp", Listen: transferAPIAddress(t), Target: transferAPIAddress(t)}
	change := transferAPIPreview(t, s, c, plain)
	transferAPIExecute(t, s, c, change, "config-change")
	if w := request(s, "POST", "/api/http/auth/preview", payload(second.ID), c); w.Code == 200 {
		t.Fatal("foreign config accepted")
	}
	reader := namedProfileLogin(t, s, "fixture-reader")
	if w := request(s, "POST", "/api/http/auth/stage", httpUsersBody(1), reader); w.Code == 200 {
		t.Fatal("reader acquired stage")
	}
	request(s, "POST", "/api/logout", `{}`, c)
	if w := request(s, "POST", "/api/http/auth/preview", payload(second.ID), c); w.Code != 401 {
		t.Fatal("retired session retained authority")
	}
}

// Real stage expiry, without a new production test seam or changing the clock.
func TestBusinessAuthUsersHTTPExpiredStage(t *testing.T) {
	s := credentialServer(t)
	c := namedProfileLogin(t, s, "fixture-owner")
	stage := httpUsersStage(t, s, c, httpUsersBody(1))
	spec := httpUsersSpec(t)
	spec.Enabled = true
	plan := httpUsersPreview(t, s, c, spec, stage.ID)
	time.Sleep(time.Until(stage.Expires) + 10*time.Millisecond)
	raw, _ := json.Marshal(map[string]any{"spec": spec, "stageId": stage.ID})
	if w := request(s, "POST", "/api/http/auth/preview", string(raw), c); w.Code == 200 {
		t.Fatal("expired stage previewed")
	}
	if w := request(s, "POST", "/api/execute", fmt.Sprintf(`{"planId":%q,"key":"expired-plan","confirm":true}`, plan.ID), c); w.Code == 200 {
		t.Fatal("expired stage executed")
	}
}

// Every real admission Hash requires a 16-byte salt read before Argon2. This
// test-only observation leaves the real entropy source and derivation intact;
// zero reads proves receipt/conflict paths derive no verifier or new runtime ID.
// These tests are serial, and no request reaches the idle business listener.
type httpUsersEntropyReader struct {
	reader io.Reader
	calls  atomic.Int64
}

func (r *httpUsersEntropyReader) Read(out []byte) (int, error) {
	r.calls.Add(1)
	return r.reader.Read(out)
}
func httpUsersEntropyCalls(run func()) int64 {
	previous := rand.Reader
	counter := &httpUsersEntropyReader{reader: previous}
	rand.Reader = counter
	defer func() { rand.Reader = previous }()
	run()
	return counter.calls.Load()
}
func httpUsersNoDerivation(t *testing.T, run func()) {
	t.Helper()
	if calls := httpUsersEntropyCalls(run); calls != 0 {
		t.Fatal("receipt/conflict derived entropy", calls)
	}
}

// Same-Spec different credentials must not recover another Plan's receipt.
func TestBusinessAuthUsersHTTPExactPlanIdempotency(t *testing.T) {
	if calls := httpUsersEntropyCalls(func() {
		_, e := identity.NewPasswords(func(string) (bool, error) { return false, nil }).Hash(httpUsersPassword)
		if e != nil {
			t.Fatal(e)
		}
	}); calls != 1 {
		t.Fatal("salt observer did not observe one actual Hash", calls)
	}
	s := credentialServer(t)
	c := namedProfileLogin(t, s, "fixture-owner")
	spec := httpUsersSpec(t)
	spec.Enabled = true
	// A real loopback listener allows observing that recovery/conflict do not
	// replace the activated credential runtime; only synthetic credentials exist.
	a := httpUsersStage(t, s, c, httpUsersBody(2))
	pa := httpUsersPreview(t, s, c, spec, a.ID)
	first := transferAPIExecute(t, s, c, pa, "users-first-key")
	if first.Status != "succeeded" {
		t.Fatal("activation failed", first.Status, first.Code)
	}
	runtimePointer := func() uintptr {
		return reflect.ValueOf(s.gateway).Elem().FieldByName("businessAuthRuntimes").MapIndex(reflect.ValueOf("business")).Pointer()
	}
	originalRuntime := runtimePointer()
	b := httpUsersStage(t, s, c, strings.ReplaceAll(httpUsersBody(2), "private-guest", "private-next"))
	pb := httpUsersPreview(t, s, c, spec, b.ID)
	if pa.Digest != pb.Digest {
		t.Fatal("fixture Specs differ")
	}
	savedPath := reflect.ValueOf(s.gateway).Elem().FieldByName("path").String()
	for i := 0; i < 2; i++ {
		var replay core.Job
		httpUsersNoDerivation(t, func() { replay = transferAPIExecute(t, s, c, pa, "users-first-key") })
		if replay.ID != first.ID || runtimePointer() != originalRuntime {
			t.Fatal("receipt recovery mutated runtime")
		}
		if i == 0 {
			// Logout is the public cleanup path for all approvals owned by this
			// transport session. Same-account reauthentication can recover Jobs.
			request(s, "POST", "/api/logout", `{}`, c)
			c = namedProfileLogin(t, s, "fixture-owner")
			if reflect.ValueOf(s.gateway).Elem().FieldByName("plans").MapIndex(reflect.ValueOf(pa.ID)).IsValid() {
				t.Fatal("original Plan was not cleaned")
			}
			b = httpUsersStage(t, s, c, strings.ReplaceAll(httpUsersBody(2), "private-guest", "private-next"))
			pb = httpUsersPreview(t, s, c, spec, b.ID)
		}
	}
	// Refresh the state baseline after reauthentication (public stamps change).
	state := request(s, "GET", "/api/state", "", c).Body.String()
	before, e := os.ReadFile(savedPath)
	if e != nil {
		t.Fatal(e)
	}
	var w *httptest.ResponseRecorder
	httpUsersNoDerivation(t, func() {
		w = request(s, "POST", "/api/execute", fmt.Sprintf(`{"planId":%q,"key":"users-first-key","confirm":true}`, pb.ID), c)
	})
	if w.Code != 409 || !strings.Contains(w.Body.String(), "idempotency_conflict") {
		t.Fatal("cross-plan receipt shortcut", w.Code, w.Body.String())
	}
	after, e := os.ReadFile(savedPath)
	if e != nil {
		t.Fatal(e)
	}
	if string(before) != string(after) || state != request(s, "GET", "/api/state", "", c).Body.String() || runtimePointer() != originalRuntime {
		t.Fatal("conflict changed state/runtime")
	}
	second := transferAPIExecute(t, s, c, pb, "users-second-key")
	if second.ID == first.ID || second.Status != "succeeded" || runtimePointer() == originalRuntime {
		t.Fatal("fresh key failed complete replacement")
	}
	runtime := reflect.ValueOf(s.gateway).Elem().FieldByName("businessAuthRuntimes").MapIndex(reflect.ValueOf("business"))
	names := runtime.Elem().FieldByName("users")
	if names.Len() != 2 || !names.MapIndex(reflect.ValueOf("private-next-0")).IsValid() || !names.MapIndex(reflect.ValueOf("private-next-1")).IsValid() || names.MapIndex(reflect.ValueOf("private-guest-0")).IsValid() {
		t.Fatal("fresh key did not replace complete set")
	}
	// A legacy singleton is also a complete replacement, never an append.
	single := httpUsersStage(t, s, c, `{"service":"business","username":"private-single","password":"independent business synthetic phrase"}`)
	ps := httpUsersPreview(t, s, c, spec, single.ID)
	if ps.BusinessAuthUserCount != 1 {
		t.Fatal("legacy replacement count")
	}
	j := transferAPIExecute(t, s, c, ps, "legacy-complete-replacement")
	next := reflect.ValueOf(s.gateway).Elem().FieldByName("businessAuthRuntimes").MapIndex(reflect.ValueOf("business")).Elem().FieldByName("users")
	if j.Status != "succeeded" || next.Len() != 1 || !next.MapIndex(reflect.ValueOf("private-single")).IsValid() || !runtime.Elem().FieldByName("closed").Bool() {
		t.Fatal("legacy singleton retained old runtime/users")
	}
	// A successful fresh-key Execute proves the conflict did not consume B.
	httpUsersAssertPersistence(t, s, c, savedPath)
}

func httpUsersAssertPersistence(t *testing.T, s *Server, c *http.Cookie, path string) {
	t.Helper()
	saved, e := os.ReadFile(path)
	if e != nil {
		t.Fatal(e)
	}
	var envelope map[string]json.RawMessage
	if e = json.Unmarshal(saved, &envelope); e != nil {
		t.Fatal(e)
	}
	var schema int
	json.Unmarshal(envelope["schema"], &schema)
	if schema != 17 {
		t.Fatal("schema changed", schema)
	}
	// Check unique visitor input/count/list against the entire saved envelope,
	// including the management identity, before excluding its valid verifier.
	for _, forbidden := range []string{"businessAuthUserCount", "private-guest", "private-next", "private-single", httpUsersPassword, `"users"`} {
		if strings.Contains(string(saved), forbidden) {
			t.Fatal("visitor value persisted in complete envelope", forbidden)
		}
	}
	// Management identity legitimately has its own private verifier. Check the
	// entire public state and the actual disk envelope outside that known owner.
	delete(envelope, "identity")
	publicDisk, _ := json.Marshal(envelope)
	public := request(s, "GET", "/api/state", "", c)
	for _, raw := range [][]byte{publicDisk, public.Body.Bytes()} {
		for _, forbidden := range []string{"businessAuthUserCount", "private-guest", "private-next", "private-single", httpUsersPassword, "$argon2id$", `"users"`, `"verifier"`} {
			if strings.Contains(string(raw), forbidden) {
				t.Fatal("persisted/public credential inventory", forbidden)
			}
		}
	}
	s.gateway.Close()
	policy, e := identity.ParsePasswordPolicy([]byte(syntheticServerPolicy))
	if e != nil {
		t.Fatal(e)
	}
	reopened, e := core.OpenWithOptions(path, core.OpenOptions{PasswordPolicy: policy})
	if e != nil {
		t.Fatal("strict schema17 reopen", e)
	}
	defer reopened.Close()
	fresh := New(reopened, "synthetic-unused-token", "127.0.0.1:16666", nil)
	cookie := namedProfileLogin(t, fresh, "fixture-owner")
	if w := request(fresh, "GET", "/api/state", "", cookie); w.Code != 200 || !strings.Contains(w.Body.String(), `"schema":17`) || strings.Contains(w.Body.String(), "businessAuthUserCount") {
		t.Fatal("reopened public state", w.Code)
	}
	// Unknown top-level approval metadata must still be rejected on disk.
	for _, field := range []string{`"businessAuthUserCount":2`, `"users":[]`, `"verifier":"synthetic"`} {
		bad := append([]byte(nil), saved...)
		bad = append(bad[:len(bad)-1], []byte(","+field+"}")...)
		badPath := filepath.Join(t.TempDir(), "state.json")
		if e := os.WriteFile(badPath, bad, 0600); e != nil {
			t.Fatal(e)
		}
		if e := os.WriteFile(badPath+".identity-required", []byte("happy-identity-required-v1\n"), 0600); e != nil {
			t.Fatal(e)
		}
		unexpected, e := core.Open(badPath)
		if e == nil {
			unexpected.Close()
			t.Fatal("disk decoder accepted approval inventory")
		}
	}
}
