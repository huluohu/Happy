package main

import (
	"flag"
	"io"
	"testing"
)

func cfAdmission(t *testing.T, args []string, listen string) (bool, error) {
	t.Helper()
	f := flag.NewFlagSet("cf", flag.ContinueOnError)
	f.SetOutput(io.Discard)
	var input cloudflareDNSPathFlag
	f.Var(&input, "ddns-cloudflare-input", "")
	for _, n := range []string{"container-bind", "container-management-network", "management-origin", "management-tls-input", "identity-action", "identity-input", "acme-prepare-input", "mcp-credential-file", "mcp-credential-fd", "management-ca"} {
		f.String(n, "", "")
	}
	for _, n := range []string{"mcp-stdio", "healthcheck", "recovery-inspect"} {
		f.Bool(n, false, "")
	}
	if e := f.Parse(args); e != nil {
		return false, e
	}
	return admitCloudflareDNS(f, &input, listen, cloudflareDNSRequested(args))
}
func TestCloudflareNativeAdmissionValidAndOff(t *testing.T) {
	if yes, e := cfAdmission(t, nil, "0.0.0.0:1"); yes || e != nil {
		t.Fatal("absent flag changes default")
	}
	for _, p := range []string{"1024", "16666", "65535"} {
		if yes, e := cfAdmission(t, []string{"-ddns-cloudflare-input=/owned/credential.json"}, "127.0.0.1:"+p); !yes || e != nil {
			t.Fatal("explicit canonical rejected", e)
		}
	}
}
func TestCloudflareNativeAdmissionRejectsAmbiguity(t *testing.T) {
	cases := [][]string{{"-ddns-cloudflare-input="}, {"-ddns-cloudflare-input=relative"}, {"-ddns-cloudflare-input=/a/../b"}, {"-ddns-cloudflare-input=/a", "-ddns-cloudflare-input=/b"}, {"positional", "-ddns-cloudflare-input=/a"}, {"--", "-ddns-cloudflare-input=/a"}, {"-ddns-cloudflare-input=/a", "tail"}}
	for _, a := range cases {
		if yes, e := cfAdmission(t, a, "127.0.0.1:16666"); yes || e == nil {
			t.Fatal("ambiguous argv admitted")
		}
	}
}
func TestCloudflareNativeAdmissionRejectsProfiles(t *testing.T) {
	for _, v := range []string{"127.0.0.1:0", "127.0.0.1:1023", "127.0.0.1:65536", "127.0.0.1:016666", "localhost:16666", "0.0.0.0:16666", "[::1]:16666", "127.1:16666"} {
		if yes, e := cfAdmission(t, []string{"-ddns-cloudflare-input=/a"}, v); yes || e == nil {
			t.Fatal("invalid bind admitted", v)
		}
	}
	for _, a := range []string{"-container-bind=", "-container-management-network=", "-management-origin=", "-management-tls-input=", "-identity-action=", "-identity-input=", "-acme-prepare-input=", "-mcp-stdio=false", "-mcp-credential-file=", "-healthcheck=false", "-management-ca=", "-recovery-inspect=false"} {
		if yes, e := cfAdmission(t, []string{"-ddns-cloudflare-input=/a", a}, "127.0.0.1:16666"); yes || e == nil {
			t.Fatal("explicit conflicting mode admitted", a)
		}
	}
}
func TestCloudflareNativePrivateFlagRedaction(t *testing.T) {
	var f cloudflareDNSPathFlag
	f.Set("/private/secret")
	if f.String() != "" {
		t.Fatal("private path leaked")
	}
}
