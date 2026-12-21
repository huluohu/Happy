package native

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestNativeForwardV2ManifestSeparatesFreshAndForward(t *testing.T) {
	old, _ := restartProfileFixture()
	target, _ := restartProfileFixture()
	next := target.Manifest
	next.SourceCommit = strings.Repeat("a", 40)
	next.SourceTree = strings.Repeat("b", 40)
	next.Format = "happy-native-linux-forward-v2"
	next.ReleaseID = "forward-v2-" + next.SourceCommit
	next.ReleaseSequence = 2
	next.Files[0].SHA256 = strings.Repeat("9", 64)
	next.UpgradeFrom = []UpgradeFrom{{ReleaseID: old.Manifest.ReleaseID, BinarySHA256: binaryHash(old.Manifest), CompatibilityEvidenceSHA256: strings.Repeat("8", 64)}}
	raw, err := json.Marshal(next)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := parseManifest(raw); err != nil {
		t.Fatalf("valid forward-only manifest syntax: %v", err)
	}
	for name, edit := range map[string]func(*Manifest){
		"fresh with forward grants": func(m *Manifest) { m.Format = old.Manifest.Format; m.ReleaseID = "candidate-v2-" + m.SourceCommit },
		"no earlier release":        func(m *Manifest) { m.UpgradeFrom = []UpgradeFrom{} },
		"not single lineage": func(m *Manifest) {
			m.UpgradeFrom = append(m.UpgradeFrom, UpgradeFrom{ReleaseID: "candidate-v2-" + strings.Repeat("e", 40), BinarySHA256: strings.Repeat("7", 64), CompatibilityEvidenceSHA256: strings.Repeat("6", 64)})
		},
		"sequence one":          func(m *Manifest) { m.ReleaseSequence = 1 },
		"wrong profile":         func(m *Manifest) { m.CLIProfile = restartHTTPSCLI },
		"wrong source id":       func(m *Manifest) { m.ReleaseID = "forward-v2-" + strings.Repeat("c", 40) },
		"unknown write ceiling": func(m *Manifest) { m.StateWriteCeiling++ },
	} {
		t.Run(name, func(t *testing.T) {
			invalid := next
			invalid.UpgradeFrom = append([]UpgradeFrom{}, next.UpgradeFrom...)
			edit(&invalid)
			raw, err := json.Marshal(invalid)
			if err != nil {
				t.Fatal(err)
			}
			if _, err = parseManifest(raw); err == nil {
				t.Fatalf("accepted %s", name)
			}
		})
	}
}
