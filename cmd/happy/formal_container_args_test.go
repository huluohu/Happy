package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestFormalContainerArgsExactRequestDetection(t *testing.T) {
	for _, a := range [][]string{{"-formal-container-profile=/private/p"}, {"--formal-container-profile", "/private/p"}, {"--", "-formal-container-profile="}, {"positional", "--formal-container-profile"}} {
		if !formalContainerRequested(a) {
			t.Fatal("request lost behind parser stop")
		}
	}
	for _, a := range [][]string{nil, {"-formal-container-profile-extra=/private/p"}, {"/private/-formal-container-profile"}, {"-local-ai-model=/private/p"}} {
		if formalContainerRequested(a) {
			t.Fatal("unrelated mode captured")
		}
	}
}
func TestFormalContainerArgsClosedGrammar(t *testing.T) {
	for _, a := range [][]string{{"-formal-container-profile=/private/profile.json"}, {"--formal-container-profile=/private/profile.json"}, {"-formal-container-profile", "/private/profile.json"}, {"--formal-container-profile", "/private/profile.json"}} {
		p, e := admitFormalContainerArgs(a)
		if e != nil || p != "/private/profile.json" {
			t.Fatal("valid exact invocation rejected", e)
		}
	}
	cases := [][]string{nil, {"-formal-container-profile"}, {"-formal-container-profile="}, {"-formal-container-profile=relative"}, {"-formal-container-profile=/private/../p"}, {"-formal-container-profile=/private/\nmarker"}, {"-formal-container-profile=" + strings.Repeat("x", 4097)}, {"--", "-formal-container-profile=/private/p"}, {"positional", "-formal-container-profile=/private/p"}, {"-formal-container-profile=/private/p", "--"}, {"-formal-container-profile=/private/p", "-formal-container-profile=/private/p"}, {"-formal-container-profile=/private/p", "--formal-container-profile=/private/other"}}
	for _, other := range []string{"-h", "-help", "-unknown=secret-marker", "-data=", "-listen=", "-container-bind=", "-container-management-network=", "-management-origin=", "-management-tls-input=", "-management-ca=", "-password-policy=", "-identity-action=initialize-interactive", "-identity-input=", "-recovery-inspect=", "-acme-prepare-input=", "-local-ai-engine=", "-local-ai-model=", "-ddns-cloudflare-input=", "-mcp-stdio=false", "-mcp-credential-file=", "-mcp-credential-fd=", "-healthcheck=false", "-rclone-binary=", "-oidc-secrets=", "-terminal-profiles=", "-cloudflared-binary=", "-docker-input=", "-passkey-origin=", "-device-authorization=false"} {
		cases = append(cases, []string{"-formal-container-profile=/private/p", other})
	}
	for _, a := range cases {
		p, e := admitFormalContainerArgs(a)
		if p != "" || e == nil || e.Error() != "formal_container_startup_conflict" {
			t.Fatal("invalid invocation escaped or leaked input", e)
		}
	}
}
func TestFormalContainerArgsLoadsProfileWithoutStarting(t *testing.T) {
	dir, b := formalProfileFixture(t, false)
	path := filepath.Join(dir, "profile.json")
	if e := os.WriteFile(path, b, 0600); e != nil {
		t.Fatal(e)
	}
	if _, e := loadFormalContainerProfileArgs([]string{"-formal-container-profile=" + path}); e != nil {
		t.Fatal("valid profile did not load", e)
	}
	for _, n := range []string{"state.json", "state.json.lock", "access-token"} {
		if _, e := os.Lstat(filepath.Join(dir, n)); !os.IsNotExist(e) {
			t.Fatal("profile loading started state lifecycle", n, e)
		}
	}
	// Wrong argv must fail before a known absent file is read.
	if _, e := loadFormalContainerProfileArgs([]string{"-formal-container-profile=" + filepath.Join(dir, "absent"), "-healthcheck=false"}); e == nil || e.Error() != "formal_container_startup_conflict" {
		t.Fatal("conflict reached private reader", e)
	}
	if _, e := loadFormalContainerProfileArgs([]string{"-formal-container-profile=" + filepath.Join(dir, "absent")}); e == nil || e.Error() != "formal_container_profile_unavailable" {
		t.Fatal("missing profile fell through", e)
	}
}
