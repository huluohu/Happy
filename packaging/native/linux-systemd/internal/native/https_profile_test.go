package native

import (
	"encoding/json"
	"slices"
	"strings"
	"testing"
)

func httpsProfileFixture() (Release, restartWireV2) {
	http, w := restartProfileFixture()
	m := http.Manifest
	m.Format, m.CLIProfile, m.ReleaseID = restartHTTPSManifest, restartHTTPSCLI, "candidate-https-v2-"+m.SourceCommit
	for i, row := range m.Files {
		if row.Path == "happy.service.in" {
			m.Files[i].SHA256 = digest([]byte(httpsTemplate))
			m.Files[i].Size = int64(len(httpsTemplate))
		}
	}
	raw, _ := json.Marshal(m)
	r := manifestRelease(m, digest(raw), "")
	r.Directory = ProductionPaths().Releases + "/" + r.ID + "-" + r.BinarySHA256[:16]
	w.Profile = restartHTTPSCLI
	return r, w
}

func TestHTTPSRestartProfileBinding(t *testing.T) {
	r, w := httpsProfileFixture()
	ordinary, ow := restartProfileFixture()
	raw, _ := json.Marshal(w)
	plain, _ := json.Marshal(ow)
	if !slices.Equal(inspectionArgumentsForRelease(r), []string{"--native-restart-inspect-https-v2"}) {
		t.Fatal("wrong observer")
	}
	if _, e := parseReleaseInspection(r, plain); e == nil {
		t.Fatal("accepted HTTP observation")
	}
	if _, e := parseReleaseInspection(ordinary, raw); e == nil {
		t.Fatal("HTTPS observation accepted in HTTP profile")
	}
	observed, e := parseReleaseInspection(r, raw)
	if e != nil || AdmitReleaseInspection(r, observed, RestartAdmission) != nil || AdmitReleaseInspection(r, observed, UpgradeAdmission) == nil || AdmitReleaseInspection(ordinary, observed, RestartAdmission) == nil {
		t.Fatal("profile-scoped restart admission", e)
	}
	for _, change := range []func(*Manifest){
		func(m *Manifest) { m.CLIProfile = restartCLIV2 },
		func(m *Manifest) { m.Format = restartManifestV2 },
		func(m *Manifest) { m.ReleaseID = ordinary.ID },
		func(m *Manifest) { m.AdapterABI = 1 },
		func(m *Manifest) { m.Files = ordinary.Manifest.Files },
		func(m *Manifest) { m.ReleaseSequence = 2 },
		func(m *Manifest) { m.UpgradeFrom = []UpgradeFrom{{}} },
	} {
		changed := r.Manifest
		change(&changed)
		if validateManifest(changed) == nil {
			t.Fatal("unapproved HTTPS tuple")
		}
	}
}

func TestHTTPSUnitAndProbeSeparation(t *testing.T) {
	r, _ := httpsProfileFixture()
	expected := r.Directory + "/happy -listen 127.0.0.1:16666 -data /var/lib/happy -password-policy /var/lib/happy/password-policy.json --management-origin https://127.0.0.1:16666 --management-tls-input /var/lib/happy/management-tls.json --management-trust-ca"
	unit, e := RenderUnit(r, goodOwner())
	if e != nil || strings.Count(string(unit), "ExecStart=") != 1 || !strings.Contains(string(unit), "\nExecStart="+expected+"\n") || strings.Join(serviceArguments(r), " ") != expected {
		t.Fatal("unreviewed unit", e)
	}
	argv := func(s string) []byte { return []byte(strings.ReplaceAll(s, " ", "\x00") + "\x00") }
	if !exactProcessArguments(argv(expected), r) {
		t.Fatal("process mismatch")
	}
	for _, other := range []string{strings.Split(expected, " --management-origin")[0], strings.TrimSuffix(expected, " --management-trust-ca"), strings.Replace(expected, "127.0.0.1", "0.0.0.0", 1), expected + " --management-tls-reload"} {
		if exactProcessArguments(argv(other), r) {
			t.Fatal("alternate process accepted")
		}
	}
	if !slices.Equal(healthArguments(r), []string{"--native-https-health-v2"}) {
		t.Fatal("probe must use CA only")
	}
	plain, _ := restartProfileFixture()
	for _, legacy := range []Release{plain, testRelease()} {
		raw, e := RenderUnit(legacy, goodOwner())
		if e != nil || strings.Contains(string(raw), "--management-") || !slices.Equal(healthArguments(legacy), []string{"-healthcheck", "-listen", "127.0.0.1:16666"}) {
			t.Fatal("legacy defaults changed", e)
		}
	}
}
