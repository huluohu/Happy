package core

import (
	"bufio"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"testing"
)

func staticSpec(t *testing.T, g *Gateway, site string) Spec {
	t.Helper()
	dir := filepath.Join(filepath.Dir(g.path), "sites", site)
	if e := os.MkdirAll(dir, 0700); e != nil {
		t.Fatal(e)
	}
	if e := os.WriteFile(filepath.Join(dir, "index.html"), []byte("<h1>Public fixture</h1>"), 0600); e != nil {
		t.Fatal(e)
	}
	var s Spec
	b, _ := json.Marshal(map[string]any{"kind": "static", "name": "site", "listen": freeAddress(t), "site": site, "enabled": true})
	if e := json.Unmarshal(b, &s); e != nil {
		t.Fatal(e)
	}
	return s
}
func TestStaticSiteApprovalServeCacheAndDisable(t *testing.T) {
	g := openTest(t)
	s := staticSpec(t, g, "demo")
	p, e := g.Preview(owner, s)
	if e != nil {
		t.Fatal("static preview missing:", e)
	}
	if _, e = g.Execute(owner, p.ID, "static-start"); e != nil {
		t.Fatal(e)
	}
	res, e := http.Get("http://" + s.Listen + "/")
	if e != nil {
		t.Fatal(e)
	}
	body, _ := io.ReadAll(res.Body)
	res.Body.Close()
	if res.StatusCode != 200 || string(body) != "<h1>Public fixture</h1>" {
		t.Fatal(res.Status, string(body))
	}
	tag := res.Header.Get("ETag")
	if tag == "" || res.Header.Get("X-Content-Type-Options") != "nosniff" {
		t.Fatal("missing safe cache headers")
	}
	req, _ := http.NewRequest("GET", "http://"+s.Listen+"/", nil)
	req.Header.Set("If-None-Match", tag)
	res, e = http.DefaultClient.Do(req)
	if e != nil {
		t.Fatal(e)
	}
	res.Body.Close()
	if res.StatusCode != 304 {
		t.Fatal(res.Status)
	}
	s = p.After
	s.Enabled = false
	p, e = g.Preview(owner, s)
	if e != nil {
		t.Fatal(e)
	}
	if _, e = g.Execute(owner, p.ID, "static-stop"); e != nil {
		t.Fatal(e)
	}
	if res, e = http.Get("http://" + s.Listen + "/"); e == nil {
		res.Body.Close()
		t.Fatal("disabled listener open")
	}
}

func TestStaticSiteRejectsUnsafeImports(t *testing.T) {
	for _, kind := range []string{"root-link", "file-link", "directory-link", "hard-link", "dot-file", "oversize", "private-extension"} {
		t.Run(kind, func(t *testing.T) {
			g := openTest(t)
			s := staticSpec(t, g, "demo")
			dir := filepath.Join(filepath.Dir(g.path), "sites", "demo")
			outside := filepath.Join(t.TempDir(), "private.txt")
			os.WriteFile(outside, []byte("PRIVATE_OUTSIDE"), 0600)
			switch kind {
			case "root-link":
				os.RemoveAll(dir)
				os.Symlink(filepath.Dir(outside), dir)
			case "file-link":
				os.Symlink(outside, filepath.Join(dir, "leak.txt"))
			case "directory-link":
				os.Symlink(filepath.Dir(outside), filepath.Join(dir, "leak"))
			case "hard-link":
				if e := os.Link(outside, filepath.Join(dir, "leak.txt")); e != nil {
					t.Fatal(e)
				}
			case "dot-file":
				os.WriteFile(filepath.Join(dir, ".env"), []byte("PRIVATE"), 0600)
			case "private-extension":
				os.WriteFile(filepath.Join(dir, "secret.key"), []byte("PRIVATE"), 0600)
			case "oversize":
				os.WriteFile(filepath.Join(dir, "big.txt"), make([]byte, (2<<20)+1), 0600)
			}
			if _, e := g.Preview(owner, s); e == nil {
				t.Fatal("unsafe import accepted:", kind)
			}
		})
	}
}
func TestStaticSiteContentChangeRequiresFreshApprovalAndRestart(t *testing.T) {
	path := filepath.Join(t.TempDir(), "state.json")
	g, e := Open(path)
	if e != nil {
		t.Fatal(e)
	}
	defer func() { g.Close() }()
	s := staticSpec(t, g, "demo")
	p, e := g.Preview(owner, s)
	if e != nil {
		t.Fatal(e)
	}
	index := filepath.Join(filepath.Dir(path), "sites", "demo", "index.html")
	os.WriteFile(index, []byte("new public content"), 0600)
	if j, e := g.Execute(owner, p.ID, "stale-content"); e != nil || j.Status != "failed" || j.Code != "site_changed" {
		t.Fatal("stale content approval applied", j, e)
	}
	p, e = g.Preview(owner, s)
	if e != nil {
		t.Fatal(e)
	}
	if _, e = g.Execute(owner, p.ID, "fresh-content"); e != nil {
		t.Fatal(e)
	}
	os.WriteFile(index, []byte("unapproved change"), 0600)
	res, e := http.Get("http://" + s.Listen + "/")
	if e != nil {
		t.Fatal(e)
	}
	b, _ := io.ReadAll(res.Body)
	res.Body.Close()
	if string(b) != "new public content" {
		t.Fatal("live unapproved bytes", string(b))
	}
	g.Close()
	g, e = Open(path)
	if e != nil {
		t.Fatal(e)
	}
	state, _ := g.Snapshot(owner)
	if state.Runtime[s.Name] != "failed" || state.AppliedVersion == state.Version {
		t.Fatal("changed content falsely restored", state)
	}
}
func TestStaticSiteTraversalMethodsAndRanges(t *testing.T) {
	g := openTest(t)
	s := staticSpec(t, g, "demo")
	p, e := g.Preview(owner, s)
	if e != nil {
		t.Fatal(e)
	}
	if _, e = g.Execute(owner, p.ID, "static-paths"); e != nil {
		t.Fatal(e)
	}
	for _, path := range []string{"/../state.json", "/%2e%2e/state.json", "/%252e%252e/state.json", "/a%2fb", "/a%5cb", "/.env", "//index.html", "/index.html%00", "/index.html%3afoo"} {
		c, e := net.Dial("tcp", s.Listen)
		if e != nil {
			t.Fatal(e)
		}
		fmt.Fprintf(c, "GET %s HTTP/1.1\r\nHost: %s\r\nConnection: close\r\n\r\n", path, s.Listen)
		res, e := http.ReadResponse(bufio.NewReader(c), nil)
		if e != nil {
			c.Close()
			t.Fatal(e)
		}
		res.Body.Close()
		c.Close()
		if res.StatusCode < 400 {
			t.Fatal("unsafe path accepted", path, res.Status)
		}
	}
	for _, method := range []string{"POST", "PUT", "CONNECT"} {
		req, _ := http.NewRequest(method, "http://"+s.Listen+"/", nil)
		res, e := http.DefaultClient.Do(req)
		if e != nil {
			t.Fatal(e)
		}
		res.Body.Close()
		if res.StatusCode != 405 {
			t.Fatal(method, res.Status)
		}
	}
	req, _ := http.NewRequest("GET", "http://"+s.Listen+"/", nil)
	req.Header.Set("Range", "bytes=0-3")
	res, e := http.DefaultClient.Do(req)
	if e != nil {
		t.Fatal(e)
	}
	b, _ := io.ReadAll(res.Body)
	res.Body.Close()
	if res.StatusCode != 206 || string(b) != "<h1>" {
		t.Fatal(res.Status, string(b))
	}
	req.Header.Set("Range", "bytes=0-1,3-5")
	res, e = http.DefaultClient.Do(req)
	if e != nil {
		t.Fatal(e)
	}
	res.Body.Close()
	if res.StatusCode != 416 {
		t.Fatal("multipart range accepted", res.Status)
	}
}

func TestStaticSiteDirectoryIdentityRejectsReplacement(t *testing.T) {
	dir := t.TempDir()
	os.Mkdir(filepath.Join(dir, "child"), 0700)
	os.Mkdir(filepath.Join(dir, "other"), 0700)
	root, e := os.OpenRoot(dir)
	if e != nil {
		t.Fatal(e)
	}
	defer root.Close()
	expected, e := root.Lstat("child")
	if e != nil {
		t.Fatal(e)
	}
	os.Rename(filepath.Join(dir, "child"), filepath.Join(dir, "original"))
	os.Symlink("other", filepath.Join(dir, "child"))
	opened, e := siteChild(root, "child", expected)
	if e == nil {
		opened.Close()
		t.Fatal("replaced directory accepted")
	}
}

func TestStaticSiteResourceBoundsAndPlainRestart(t *testing.T) {
	for _, kind := range []string{"count", "total", "depth", "sites-link"} {
		t.Run(kind, func(t *testing.T) {
			g := openTest(t)
			s := staticSpec(t, g, "demo")
			dir := filepath.Join(filepath.Dir(g.path), "sites", "demo")
			switch kind {
			case "count":
				for i := 0; i < 128; i++ {
					os.WriteFile(filepath.Join(dir, fmt.Sprintf("file%d.txt", i)), []byte("x"), 0600)
				}
			case "total":
				for i := 0; i < 5; i++ {
					os.WriteFile(filepath.Join(dir, fmt.Sprintf("file%d.txt", i)), make([]byte, 2<<20), 0600)
				}
			case "depth":
				for i := 0; i < 10; i++ {
					dir = filepath.Join(dir, "deep")
					os.Mkdir(dir, 0700)
				}
			case "sites-link":
				sites := filepath.Dir(dir)
				other := filepath.Join(t.TempDir(), "public")
				os.Rename(sites, other)
				os.Symlink(other, sites)
			}
			if _, e := g.Preview(owner, s); e == nil {
				t.Fatal("unsafe resource layout accepted", kind)
			}
		})
	}
	path := filepath.Join(t.TempDir(), "state.json")
	g, e := Open(path)
	if e != nil {
		t.Fatal(e)
	}
	defer func() { g.Close() }()
	s := staticSpec(t, g, "demo")
	p, e := g.Preview(owner, s)
	if e != nil {
		t.Fatal(e)
	}
	if _, e = g.Execute(owner, p.ID, "static-restart"); e != nil {
		t.Fatal(e)
	}
	g.Close()
	g, e = Open(path)
	if e != nil {
		t.Fatal(e)
	}
	req, _ := http.NewRequest("HEAD", "http://"+s.Listen+"/", nil)
	res, e := http.DefaultClient.Do(req)
	if e != nil {
		t.Fatal(e)
	}
	b, _ := io.ReadAll(res.Body)
	res.Body.Close()
	if res.StatusCode != 200 || len(b) != 0 || res.Header.Get("ETag") == "" {
		t.Fatal(res.Status, len(b))
	}
}

func TestStaticSiteConfigurationBoundaries(t *testing.T) {
	g := openTest(t)
	s := staticSpec(t, g, "demo")
	for _, id := range []string{"../demo", "/tmp/demo", "demo/nested", ".hidden"} {
		bad := s
		bad.Site = id
		if _, e := g.Preview(owner, bad); e == nil {
			t.Fatal("arbitrary site path accepted", id)
		}
	}
	bad := s
	bad.Target = "127.0.0.1:19090"
	if _, e := g.Preview(owner, bad); e == nil {
		t.Fatal("hidden proxy target accepted")
	}
	viewer := owner
	viewer.Role = "viewer"
	if _, e := g.Preview(viewer, s); e == nil {
		t.Fatal("viewer can configure public files")
	}
	specs := []Spec{}
	for i := 0; i < 17; i++ {
		entry := s
		entry.Name = fmt.Sprintf("site%d", i)
		entry.Enabled = false
		specs = append(specs, entry)
	}
	if e := validateServices(specs); e == nil {
		t.Fatal("unbounded site count accepted")
	}
	p, e := g.Preview(owner, s)
	if e != nil {
		t.Fatal(e)
	}
	if _, e = g.Execute(owner, p.ID, "site-host"); e != nil {
		t.Fatal(e)
	}
	req, _ := http.NewRequest("GET", "http://"+s.Listen+"/", nil)
	req.Host = "evil.invalid"
	res, e := http.DefaultClient.Do(req)
	if e != nil {
		t.Fatal(e)
	}
	res.Body.Close()
	if res.StatusCode != 400 {
		t.Fatal("arbitrary host accepted", res.Status)
	}
	res, e = http.Get("http://" + s.Listen + "/missing/")
	if e != nil {
		t.Fatal(e)
	}
	res.Body.Close()
	if res.StatusCode != 404 {
		t.Fatal("directory listing or fallback", res.Status)
	}
}
