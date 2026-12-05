package waf

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func policy() Policy {
	return Policy{Version: "coraza-typed-v1", Mode: "enforce", MaxRequestBytes: 65536, MaxResponseBytes: 65536, MaxHeaderBytes: 8192, MaxConcurrent: 4, TimeoutMillis: 1000, Rules: []Rule{{ID: 1001, Phase: 2, Variable: "ARGS", Operator: "detectSQLi"}, {ID: 1002, Phase: 2, Variable: "REQUEST_BODY", Operator: "rx", Pattern: "(?i)<script"}, {ID: 1003, Phase: 4, Variable: "RESPONSE_BODY", Operator: "contains", Pattern: "private-report-marker"}}}
}
func TestRealCorazaRequestResponseAndDetection(t *testing.T) {
	for _, mode := range []string{"enforce", "detect"} {
		t.Run(mode, func(t *testing.T) {
			p := policy()
			p.Mode = mode
			e, err := Compile(context.Background(), p)
			if err != nil {
				t.Fatal(err)
			}
			defer e.Close()
			r := httptest.NewRequest("GET", "http://app.test/?q=1%20OR%201%3D1--", nil)
			tx, result, err := e.Begin(context.Background(), r, nil)
			if err != nil {
				t.Fatal(err)
			}
			if tx != nil {
				defer tx.Close()
			}
			if len(result.Matches) == 0 || result.Matches[0].RuleID != 1001 || result.Blocked != (mode == "enforce") {
				t.Fatalf("real SQLi detection not applied: %+v", result)
			}
			r = httptest.NewRequest("POST", "http://app.test/", strings.NewReader("<script>alert(1)</script>"))
			r.Header.Set("Content-Type", "text/plain")
			tx, result, err = e.Begin(context.Background(), r, []byte("<script>alert(1)</script>"))
			if err != nil {
				t.Fatal(err)
			}
			if tx != nil {
				tx.Close()
			}
			if len(result.Matches) == 0 || result.Blocked != (mode == "enforce") {
				t.Fatal("body phase did not use engine", result)
			}
			r = httptest.NewRequest("GET", "http://app.test/safe", nil)
			tx, result, err = e.Begin(context.Background(), r, nil)
			if err != nil || result.Blocked || tx == nil {
				t.Fatal(result, err)
			}
			result, err = tx.Response(200, http.Header{"Content-Type": {"text/plain"}}, []byte("private-report-marker"))
			tx.Close()
			if err != nil || len(result.Matches) == 0 || result.Blocked != (mode == "enforce") {
				t.Fatal("response engine", result, err)
			}
			raw, _ := json.Marshal(result)
			if strings.Contains(string(raw), "private-report-marker") {
				t.Fatal("decision leaks response content")
			}
		})
	}
}
func TestTypedRulesCannotInjectCapabilities(t *testing.T) {
	for _, change := range []func(*Policy){
		func(p *Policy) { p.Rules[0].Variable = "ARGS\nInclude /etc/passwd" },
		func(p *Policy) { p.Rules[0].Operator = "pmFromFile"; p.Rules[0].Pattern = "/etc/passwd" },
		func(p *Policy) {
			p.Rules[0].Operator = "rx"
			p.Rules[0].Pattern = "x\" \"id:9,exec:/bin/sh\"\nInclude /etc/passwd"
		},
		func(p *Policy) { p.Rules[0].Operator = "rx"; p.Rules[0].Pattern = "%{REQUEST_HEADERS.host}" },
		func(p *Policy) { p.Rules[0].Operator = "rx"; p.Rules[0].Pattern = "[" },
	} {
		p := policy()
		change(&p)
		if e, err := Compile(context.Background(), p); err == nil {
			e.Close()
			t.Fatal("unsafe typed capability accepted")
		}
	}
}
func TestExactExceptionsAndDigestOwnership(t *testing.T) {
	p := policy()
	p.Exceptions = []Exception{{Method: "GET", Path: "/approved", RuleIDs: []int{1001}, Reason: "approved test endpoint"}}
	e, err := Compile(context.Background(), p)
	if err != nil {
		t.Fatal(err)
	}
	defer e.Close()
	digest := e.Digest()
	p.Rules[0].Pattern = "changed"
	p.Exceptions[0].RuleIDs[0] = 1002
	for _, target := range []struct {
		method, path string
		blocked      bool
	}{{"GET", "/approved", false}, {"POST", "/approved", true}, {"GET", "/approved/", true}, {"GET", "/%61pproved", true}} {
		r := httptest.NewRequest(target.method, "http://app.test"+target.path+"?q=1%20OR%201%3D1--", nil)
		tx, result, err := e.Begin(context.Background(), r, nil)
		if tx != nil {
			tx.Close()
		}
		if err != nil || result.Blocked != target.blocked {
			t.Fatal(target, result, err)
		}
	}
	if e.Digest() != digest {
		t.Fatal("caller mutated compiled digest")
	}
}

func TestHeaderPhasesDoNotLeakSecrets(t *testing.T) {
	p := policy()
	p.Rules = []Rule{{ID: 2001, Phase: 1, Variable: "REQUEST_HEADERS", Operator: "contains", Pattern: "synthetic-password-marker"}, {ID: 2002, Phase: 3, Variable: "RESPONSE_HEADERS", Operator: "contains", Pattern: "synthetic-cookie-marker"}}
	e, err := Compile(context.Background(), p)
	if err != nil {
		t.Fatal(err)
	}
	defer e.Close()
	r := httptest.NewRequest("GET", "http://app.test/", nil)
	r.Header.Set("Cookie", "synthetic-password-marker")
	tx, result, err := e.Begin(context.Background(), r, nil)
	if tx != nil {
		tx.Close()
	}
	if err != nil || !result.Blocked || len(result.Matches) != 1 || result.Matches[0].Phase != 1 {
		t.Fatal(result, err)
	}
	raw, _ := json.Marshal(result)
	if strings.Contains(string(raw), "synthetic-password-marker") || strings.Contains(string(raw), "Cookie") {
		t.Fatal("request secret leaked")
	}
	r = httptest.NewRequest("GET", "http://app.test/", nil)
	tx, _, err = e.Begin(context.Background(), r, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Close()
	result, err = tx.Response(200, http.Header{"Set-Cookie": {"synthetic-cookie-marker"}}, nil)
	if err != nil || !result.Blocked || result.Matches[0].Phase != 3 {
		t.Fatal(result, err)
	}
	raw, _ = json.Marshal(result)
	if strings.Contains(string(raw), "synthetic-cookie-marker") {
		t.Fatal("response cookie leaked")
	}
}
func TestRealCorazaJSONAndFormBodyProcessors(t *testing.T) {
	p := policy()
	p.Rules = []Rule{{ID: 3001, Phase: 2, Variable: "ARGS", Operator: "detectXSS"}}
	e, err := Compile(context.Background(), p)
	if err != nil {
		t.Fatal(err)
	}
	defer e.Close()
	for _, value := range []struct{ mime, body string }{{"application/json", `{"q":"<script>alert(1)</script>"}`}, {"application/x-www-form-urlencoded", "q=%3Cscript%3Ealert(1)%3C%2Fscript%3E"}} {
		r := httptest.NewRequest("POST", "http://app.test/", nil)
		r.Header.Set("Content-Type", value.mime)
		tx, result, err := e.Begin(context.Background(), r, []byte(value.body))
		if tx != nil {
			tx.Close()
		}
		if err != nil || !result.Blocked {
			t.Fatal(value.mime, result, err)
		}
	}
}
