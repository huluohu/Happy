package waf

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestTypedPolicyWireIsExact(t *testing.T) {
	raw, _ := json.Marshal(policy())
	if _, e := DecodePolicy(raw); e != nil {
		t.Fatal(e)
	}
	for _, bad := range []string{string(raw[:len(raw)-1]) + `,"Mode":"detect"}`, string(raw[:len(raw)-1]) + `,"mode":"detect"}`, string(raw[:len(raw)-1]) + `,"directives":"Include /synthetic-secret"}`, `{"version":null}`, `{"rules":[{"ID":1001}]}`, `{"rules":[{"id":1001,"id":1002}]}`, `null`} {
		if _, e := DecodePolicy([]byte(bad)); e == nil {
			t.Fatal("ambiguous policy accepted")
		}
	}
}
func TestEmptyJSONBodyHasNoUninspectedContent(t *testing.T) {
	p := policy()
	e, err := Compile(t.Context(), p)
	if err != nil {
		t.Fatal(err)
	}
	defer e.Close()
	r := httptest.NewRequest("POST", "http://app.test/", nil)
	r.Header.Set("Content-Type", "application/json")
	tx, _, err := e.Begin(t.Context(), r, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Close()
	if _, err = tx.Response(200, http.Header{"Content-Type": {"application/json"}}, nil); err != nil {
		t.Fatal(err)
	}
}
