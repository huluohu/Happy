package core

import (
	"net/http"
	"path/filepath"
	"testing"
)

func TestBusinessAuthStaticCannotDiscloseAnonymously(t *testing.T) {
	g, p := credentialGateway(t)
	s := staticSpec(t, g, "private")
	s.HTTPAuth = &BusinessAuthPolicy{Version: "rebuild-v1", Mode: "basic"}
	stage, e := g.StageBusinessAuth(p, s.Name, "visitor", "correct horse synthetic business password")
	if e != nil {
		t.Fatal(e)
	}
	plan, e := g.PreviewBusinessAuth(p, s, stage.ID)
	if e == nil {
		if _, e = g.Execute(p, plan.ID, "static-auth-guard"); e == nil {
			res, err := http.Get("http://" + s.Listen + "/")
			if err == nil {
				defer res.Body.Close()
				if res.StatusCode == 200 {
					t.Fatal("unwired static auth disclosed file anonymously")
				}
			}
			// P3 may activate it only through a fail-closed auth handler.
		}
	}
}
func TestBusinessAuthStaticRestartFailsClosed(t *testing.T) {
	g, _ := credentialGateway(t)
	s := staticSpec(t, g, "private")
	s.HTTPAuth = &BusinessAuthPolicy{Version: "rebuild-v1", Mode: "basic"}
	snapshot, e := loadSite(filepath.Join(filepath.Dir(g.path), "sites"), s.Site)
	if e != nil {
		t.Fatal(e)
	}
	s.SiteDigest = snapshot.digest
	state := clone(g.state)
	state.Services = []Spec{s}
	state.Schema = 16
	path := g.path
	g.Close()
	if e = save(path, state); e != nil {
		t.Fatal(e)
	}
	reopened, e := Open(path)
	if e == nil {
		defer reopened.Close()
		res, err := http.Get("http://" + s.Listen + "/")
		if err == nil {
			defer res.Body.Close()
			if res.StatusCode == 200 {
				t.Fatal("restart without RAM disclosed static file")
			}
		}
	}
}
