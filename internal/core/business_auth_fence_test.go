package core

import (
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestBusinessAuthUnknownNewReservationCannotFallThrough(t *testing.T) {
	g, p := credentialGateway(t)
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.Write([]byte("UNAUTHENTICATED ROOT")) }))
	defer up.Close()
	root := Spec{Name: "root", Kind: "http", Listen: freeAddress(t), Target: strings.TrimPrefix(up.URL, "http://"), Enabled: true}
	plan, e := g.Preview(p, root)
	if e != nil {
		t.Fatal(e)
	}
	if _, e = g.Execute(p, plan.ID, "root"); e != nil {
		t.Fatal(e)
	}
	s := root
	s.Name = "protected"
	s.HTTPPathPrefix = "/private"
	s.Enabled = false
	s.HTTPAuth = &BusinessAuthPolicy{Version: "rebuild-v1", Mode: "basic"}
	plan, e = g.Preview(p, s)
	if e != nil {
		t.Fatal(e)
	}
	g.writer = &failingWriter{path: g.path, at: 2}
	if _, e = g.Execute(p, plan.ID, "unknown-protected"); e == nil {
		t.Fatal("expected unknown")
	}
	assertBusinessFence(t, root.Listen, "/private")
}
func assertBusinessFence(t *testing.T, listen, path string) {
	t.Helper()
	res, e := http.Get("http://" + listen + path)
	if e != nil {
		return
	}
	defer res.Body.Close()
	body, _ := io.ReadAll(res.Body)
	if res.StatusCode != 503 {
		t.Fatalf("uncertain auth reservation fell through: %d %s", res.StatusCode, body)
	}
}
func TestBusinessAuthUnknownDisabledMoveFencesBothAddresses(t *testing.T) {
	g, p := credentialGateway(t)
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.Write([]byte("UNAUTHENTICATED ROOT")) }))
	defer up.Close()
	addresses := []string{freeAddress(t), freeAddress(t)}
	for i, address := range addresses {
		root := Spec{Name: []string{"root-old", "root-new"}[i], Kind: "http", Listen: address, Target: strings.TrimPrefix(up.URL, "http://"), Enabled: true}
		plan, e := g.Preview(p, root)
		if e != nil {
			t.Fatal(e)
		}
		if _, e = g.Execute(p, plan.ID, root.Name); e != nil {
			t.Fatal(e)
		}
	}
	s := Spec{Name: "protected", Kind: "http", Listen: addresses[0], Target: strings.TrimPrefix(up.URL, "http://"), HTTPPathPrefix: "/private", HTTPAuth: &BusinessAuthPolicy{Version: "rebuild-v1", Mode: "basic"}}
	plan, e := g.Preview(p, s)
	if e != nil {
		t.Fatal(e)
	}
	if _, e = g.Execute(p, plan.ID, "reserve"); e != nil {
		t.Fatal(e)
	}
	s.Listen = addresses[1]
	plan, e = g.Preview(p, s)
	if e != nil {
		t.Fatal(e)
	}
	g.writer = &failingWriter{path: g.path, at: 2}
	if _, e = g.Execute(p, plan.ID, "move-unknown"); e == nil {
		t.Fatal("expected unknown")
	}
	for _, address := range addresses {
		assertBusinessFence(t, address, "/private")
	}
}
