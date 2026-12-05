package mcpstdio

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestCredentialAndActualNarrowHTTP(t *testing.T) {
	token := strings.Repeat("a", 64)
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/mcp/read" || r.Method != "POST" || r.Header.Get("Authorization") != "Bearer "+token || r.Header.Get("Cookie") != "" || r.Header.Get("Origin") != "" {
			t.Error("wrong narrow request")
		}
		w.Header().Set("Cache-Control", "no-store")
		json.NewEncoder(w).Encode(ReadResult{ConfigVersion: 7, Services: []Service{{Name: "alpha", Kind: "tcp", Runtime: "stopped"}}, EvidenceAt: time.Unix(0, 0).UTC()})
	}))
	defer s.Close()
	raw := []byte(`{"version":1,"endpoint":"` + s.URL + `/api/mcp/read","token":"` + token + `"}`)
	c, e := ParseCredential(raw)
	if e != nil {
		t.Fatal("valid credential unavailable", e)
	}
	for _, v := range []string{fmt.Sprint(c), fmt.Sprintf("%#v", c), fmt.Sprintf("%+v", c)} {
		if strings.Contains(v, token) {
			t.Fatal("secret formatted")
		}
	}
	b, _ := json.Marshal(c)
	if strings.Contains(string(b), token) {
		t.Fatal("secret marshaled")
	}
	client, e := NewClient(c)
	if e != nil {
		t.Fatal(e)
	}
	defer client.Close()
	got, e := client.Read(context.Background())
	if e != nil || len(got.Services) != 1 || got.ConfigVersion != 7 {
		t.Fatal(got, e)
	}
}

func TestCredentialRejectsAmbiguousEndpoints(t *testing.T) {
	for _, endpoint := range []string{"http://localhost:1234/api/mcp/read", "http://127.0.0.2:1234/api/mcp/read", "http://127.0.0.1:01234/api/mcp/read", "http://127.0.0.1:1234/api/mcp/read?x=1", "https://127.0.0.1:1234/api/mcp/read", "http://u@127.0.0.1:1234/api/mcp/read", "http://127.0.0.1:1234/api/%6dcp/read"} {
		if _, e := ParseCredential([]byte(`{"version":1,"endpoint":"` + endpoint + `","token":"` + strings.Repeat("a", 64) + `"}`)); e == nil {
			t.Error("endpoint accepted", endpoint)
		}
	}
}
