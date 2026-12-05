package core

import (
	"io"
	"strconv"
	"testing"
)

// This separately composes the existing provider-backed TLS/auth fixture with
// real approved route changes. It is protocol/ownership evidence, not a
// substitute for the blocked private-store identity journey.
func TestReserveStopProtectedLeafNeverFallsBack(t *testing.T) {
	for _, fault := range []int{0, 1, 2} {
		t.Run(strconv.Itoa(fault), func(t *testing.T) {
			g, p, f, _, client, authority := transferAuthFixture(t)
			leaf := copySpec(f.spec)
			leaf.Enabled = false
			capacityStopApply(t, g, p, leaf, "leaf-setup-stop")
			leaf.HTTPPathPrefix, leaf.HTTPStripPrefix, leaf.Enabled = "/private", true, true
			stage, err := g.StageBusinessAuth(p, leaf.Name, "visitor", "correct horse synthetic business password")
			if err != nil {
				t.Fatal(err)
			}
			plan, err := g.PreviewBusinessAuth(p, leaf, stage.ID)
			if err != nil {
				t.Fatal(err)
			}
			if j, e := g.Execute(p, plan.ID, "leaf-setup-auth"); e != nil || j.Status != "succeeded" {
				t.Fatal(j, e)
			}
			leaf = plan.After
			public := copySpec(leaf)
			public.Name = "public-root"
			public.HTTPAuth = nil
			public.HTTPTransfer = nil
			public.HTTPPathPrefix = ""
			public.HTTPStripPrefix = false
			capacityStopApply(t, g, p, public, "leaf-setup-public")
			call := func(path string) (int, string) {
				t.Helper()
				r, e := client.Get("https://" + authority + path)
				if e != nil {
					t.Fatal(e)
				}
				defer r.Body.Close()
				body, e := io.ReadAll(r.Body)
				if e != nil {
					t.Fatal(e)
				}
				return r.StatusCode, string(body)
			}
			if status, _ := call("/private/secret"); status != 401 {
				t.Fatal("anonymous protected leaf bypass", status)
			}
			status, body := call("/private/.happy-auth/login")
			if status != 200 {
				t.Fatal(status)
			}
			action, form := visitorTLSForm(t, body, "login")
			form.Set("username", "visitor")
			form.Set("password", "correct horse synthetic business password")
			transferNativePost(t, client, authority, action, form)
			if status, body = call("/private/secret"); status != 200 || body != "buffered tail" {
				t.Fatal("real protected session missing", status, body)
			}
			if status, body = call("/public"); status != 200 || body != "buffered tail" {
				t.Fatal("public sibling missing", status, body)
			}
			reserveStopSeed(t, g)
			leaf.Enabled = false
			plan, err = g.Preview(p, leaf)
			if err != nil {
				t.Fatal(err)
			}
			if fault > 0 {
				g.writer = &failingWriter{path: g.path, at: fault}
			}
			_, err = g.Execute(p, plan.ID, "leaf-reserve-stop")
			if fault > 0 {
				code(t, err, "outcome_unknown")
			} else if err != nil {
				t.Fatal(err)
			}
			if status, body = call("/private/secret"); status != 503 || body == "buffered tail" {
				t.Fatal("stopped protected leaf fell back to public root", status, body)
			}
			if fault == 0 {
				if status, body = call("/public"); status != 200 || body != "buffered tail" {
					t.Fatal("successful leaf stop closed public sibling", status, body)
				}
			}
		})
	}
}
