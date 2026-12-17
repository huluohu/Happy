package core

import (
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
)

func TestStaticSharedMountAndDisabledReservation(t *testing.T) {
	g, p := credentialGateway(t)
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.Write([]byte("ROOT")) }))
	defer up.Close()
	root := Spec{Name: "root", Kind: "http", Listen: freeAddress(t), Target: strings.TrimPrefix(up.URL, "http://"), Enabled: true}
	plan, e := g.Preview(p, root)
	if e != nil {
		t.Fatal(e)
	}
	if _, e = g.Execute(p, plan.ID, "root-start"); e != nil {
		t.Fatal(e)
	}
	site := staticSpec(t, g, "shared")
	site.Listen = root.Listen
	site.HTTPPathPrefix = "/site"
	site.HTTPStripPrefix = true
	site.StaticPolicy = &StaticSitePolicy{Version: "rebuild-v1", IndexFiles: []string{"index.html"}, CacheMode: "no-store"}
	plan, e = g.Preview(p, site)
	if e != nil {
		t.Fatal(e)
	}
	if _, e = g.Execute(p, plan.ID, "site-start"); e != nil {
		t.Fatal(e)
	}
	site = plan.After
	client := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	res, e := client.Get("http://" + site.Listen + "/site?q=1")
	if e != nil {
		t.Fatal(e)
	}
	res.Body.Close()
	if res.StatusCode != 301 || res.Header.Get("Location") != "/site/?q=1" {
		t.Fatal("mount redirect", res.Status, res.Header)
	}
	res, e = client.Get("http://" + site.Listen + "/site/")
	if e != nil {
		t.Fatal(e)
	}
	body, _ := io.ReadAll(res.Body)
	res.Body.Close()
	if res.StatusCode != 200 || !strings.Contains(string(body), "Public fixture") {
		t.Fatal("static not served", res.Status, string(body))
	}
	site.Enabled = false
	plan, e = g.Preview(p, site)
	if e != nil {
		t.Fatal(e)
	}
	if _, e = g.Execute(p, plan.ID, "site-stop"); e != nil {
		t.Fatal(e)
	}
	res, e = client.Get("http://" + site.Listen + "/site/")
	if e != nil {
		t.Fatal(e)
	}
	body, _ = io.ReadAll(res.Body)
	res.Body.Close()
	if res.StatusCode != 503 || strings.Contains(string(body), "ROOT") {
		t.Fatal("disabled reservation fell through", res.Status, string(body))
	}
	res, e = client.Get("http://" + site.Listen + "/")
	if e != nil {
		t.Fatal(e)
	}
	body, _ = io.ReadAll(res.Body)
	res.Body.Close()
	if string(body) != "ROOT" {
		t.Fatal("sibling interrupted")
	}
}
func TestStaticPrivateTargetlessPolicy(t *testing.T) {
	s := Spec{Name: "site", Kind: "static", Site: "site", Listen: "10.77.0.2:18080", Network: &NetworkPolicy{Mode: "private-v1", SourceCIDRs: []string{"10.77.0.0/24"}}}
	if e := validate(s); e != nil {
		t.Fatal("targetless private static rejected", e)
	}
	if e := validateManagementPort(s, 18080); e == nil {
		t.Fatal("management listen allowed")
	}
	s.Network.TargetCIDR = "10.77.0.0/24"
	if validate(s) == nil {
		t.Fatal("static target permission accepted")
	}
}

func TestStaticUnknownDisabledMoveFencesOldAndNewOnly(t *testing.T) {
	for _, at := range []int{1, 2, 3} {
		for _, after := range []bool{false, true} {
			t.Run(fmt.Sprintf("save%d-after%v", at, after), func(t *testing.T) {
				g, p := credentialGateway(t)
				up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.Write([]byte("ROOT")) }))
				defer up.Close()
				// Keep the three ports distinct until each real root takes over.
				// Releasing all three probes first can select the same port twice.
				addresses := make([]string, 3)
				reservations := make([]net.Listener, len(addresses))
				for i := range reservations {
					listener, err := net.Listen("tcp4", "127.0.0.1:0")
					if err != nil {
						t.Fatal(err)
					}
					t.Cleanup(func() { _ = listener.Close() })
					reservations[i], addresses[i] = listener, listener.Addr().String()
				}
				for i, address := range addresses {
					if err := reservations[i].Close(); err != nil {
						t.Fatal(err)
					}
					root := Spec{Name: []string{"root-old", "root-new", "unrelated"}[i], Kind: "http", Listen: address, Target: strings.TrimPrefix(up.URL, "http://"), Enabled: true}
					plan, e := g.Preview(p, root)
					if e != nil {
						t.Fatal(e)
					}
					if _, e = g.Execute(p, plan.ID, root.Name); e != nil {
						t.Fatal(e)
					}
				}
				s := staticSpec(t, g, "private-static")
				s.Listen = addresses[0]
				s.HTTPPathPrefix = "/private"
				s.HTTPStripPrefix = true
				s.Enabled = false
				plan, e := g.Preview(p, s)
				if e != nil {
					t.Fatal(e)
				}
				if _, e = g.Execute(p, plan.ID, "static-reserve"); e != nil {
					t.Fatal(e)
				}
				s.Listen = addresses[1]
				plan, e = g.Preview(p, s)
				if e != nil {
					t.Fatal(e)
				}
				g.writer = &failingWriter{path: g.path, at: at, after: after}
				if _, e = g.Execute(p, plan.ID, "static-move-unknown"); e == nil {
					t.Fatal("expected unknown")
				}
				for _, address := range addresses[:2] {
					assertBusinessFence(t, address, "/private")
				}
				res, e := http.Get("http://" + addresses[2] + "/")
				if e != nil {
					t.Fatal("unrelated confirmed listener stopped", e)
				}
				body, _ := io.ReadAll(res.Body)
				res.Body.Close()
				if res.StatusCode != 200 || string(body) != "ROOT" {
					t.Fatal("unrelated listener changed")
				}
			})
		}
	}
}

func TestSharedReservedBusinessEndpointsNeverReachGenericProxy(t *testing.T) {
	g, p := credentialGateway(t)
	var hits atomic.Int64
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { hits.Add(1); w.WriteHeader(200) }))
	defer up.Close()
	root := Spec{Name: "root", Kind: "http", Listen: freeAddress(t), Target: strings.TrimPrefix(up.URL, "http://"), Enabled: true}
	plan, e := g.Preview(p, root)
	if e != nil {
		t.Fatal(e)
	}
	if _, e = g.Execute(p, plan.ID, "reserved-root"); e != nil {
		t.Fatal(e)
	}
	for _, path := range []string{"/.happy-auth/login", "/%2ehappy-auth/login", "/%252ehappy-auth/login"} {
		res, e := http.Get("http://" + root.Listen + path)
		if e != nil {
			t.Fatal(e)
		}
		res.Body.Close()
		if res.StatusCode != 404 && res.StatusCode != 400 {
			t.Fatalf("reserved path %s reached generic handler: %d", path, res.StatusCode)
		}
	}
	if hits.Load() != 0 {
		t.Fatal("reserved namespace reached upstream")
	}
}

func TestStaticMountedEscapedDirectoryKeepsPublicPrefix(t *testing.T) {
	g, p := credentialGateway(t)
	s := staticSpec(t, g, "escaped")
	s.HTTPPathPrefix = "/site"
	s.HTTPStripPrefix = true
	s.StaticPolicy = &StaticSitePolicy{Version: "rebuild-v1", IndexFiles: []string{"index.html"}, CacheMode: "no-store"}
	dir := filepath.Join(filepath.Dir(g.path), "sites", s.Site, "a#b")
	if e := os.Mkdir(dir, 0700); e != nil {
		t.Fatal(e)
	}
	if e := os.WriteFile(filepath.Join(dir, "index.html"), []byte("ESCAPED"), 0600); e != nil {
		t.Fatal(e)
	}
	plan, e := g.Preview(p, s)
	if e != nil {
		t.Fatal(e)
	}
	if _, e = g.Execute(p, plan.ID, "escaped-static"); e != nil {
		t.Fatal(e)
	}
	client := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	res, e := client.Get("http://" + s.Listen + "/site/a%23b?keep=1")
	if e != nil {
		t.Fatal(e)
	}
	res.Body.Close()
	if res.StatusCode != 301 || res.Header.Get("Location") != "/site/a%23b/?keep=1" {
		t.Fatal("mounted escaped directory", res.Status, res.Header)
	}
}
