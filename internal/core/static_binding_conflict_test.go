package core

import (
	"testing"
)

func TestStaticSharedBindingConflict(t *testing.T) {
	for _, kind := range []string{"http", "static"} {
		for _, enabled := range []bool{false, true} {
			for _, reverse := range []bool{false, true} {
				a := Spec{Name: "public", Kind: kind, Listen: "127.0.0.1:18080", HTTPPathPrefix: "/private", Enabled: true}
				if kind == "http" {
					a.Target = "127.0.0.1:18081"
				} else {
					a.Site = "public"
				}
				b := Spec{Name: "protected", Kind: "static", Site: "private", Listen: a.Listen, HTTPPathPrefix: a.HTTPPathPrefix, Enabled: enabled, HTTPAuth: &BusinessAuthPolicy{Version: "rebuild-v1", Mode: "session"}}
				pair := []Spec{a, b}
				if reverse {
					pair = []Spec{b, a}
				}
				if e := validateServices(pair); e == nil || e.Error() != "http_rule_conflict" {
					t.Errorf("kind=%s enabled=%v reverse=%v: %v", kind, enabled, reverse, e)
				}
				b.HTTPPathPrefix = "/different"
				if e := validateServices([]Spec{a, b}); e != nil {
					t.Errorf("distinct paths: %v", e)
				}
				b.HTTPPathPrefix = a.HTTPPathPrefix
				b.HTTPHost = "other.test:18080"
				if e := validateServices([]Spec{a, b}); e != nil {
					t.Errorf("distinct hosts: %v", e)
				}
			}
		}
	}
}

func TestStaticDisabledAuthDuplicatePreviewRejected(t *testing.T) {
	g, p := credentialGateway(t)
	root := Spec{Name: "root", Kind: "http", Listen: freeAddress(t), Target: freeAddress(t), HTTPPathPrefix: "/private", Enabled: false}
	plan, e := g.Preview(p, root)
	if e != nil {
		t.Fatal(e)
	}
	if _, e = g.Execute(p, plan.ID, "root-reservation"); e != nil {
		t.Fatal(e)
	}
	s := Spec{Name: "protected", Kind: "static", Site: "synthetic", Listen: root.Listen, HTTPPathPrefix: "/private", Enabled: false, HTTPAuth: &BusinessAuthPolicy{Version: "rebuild-v1", Mode: "session"}}
	if _, e = g.Preview(p, s); e == nil || e.Error() != "http_rule_conflict" {
		t.Fatalf("duplicate preview: %v", e)
	}
}
