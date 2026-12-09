//go:build linux

package core

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestComposePairActivationDoesNotFollowRestoredState(t *testing.T) {
	parent := t.TempDir()
	original := filepath.Join(parent, "app")
	restored := filepath.Join(parent, "restored")
	for _, dir := range []string{original, restored} {
		if err := os.Mkdir(dir, 0700); err != nil {
			t.Fatal(err)
		}
	}
	control := &frontendRenewalControl{binding: strings.Repeat("a", 64)}
	pin, err := readComposeActivationPin(original)
	if err != nil {
		t.Fatal(err)
	}
	row := &frontendPairRenewalDisk{Binding: control.binding, Revision: 1, Enabled: true, HandoffRevoked: true, ComposeActivation: &pin}
	if !(&nativeSharedTLS{control: control, composeActivationRoot: original}).pairActivationAllowed(row) {
		t.Fatal("same-directory restart lost the reviewed activation")
	}
	cold := &nativeSharedTLS{control: control, composeActivationRoot: restored}
	archived, err := json.Marshal(row)
	if err != nil {
		t.Fatal(err)
	}
	var copied frontendPairRenewalDisk
	if err := json.Unmarshal(archived, &copied); err != nil {
		t.Fatal(err)
	}
	if cold.pairActivationAllowed(&copied) || !copied.HandoffRevoked {
		t.Fatal("copied decision acquired authority or changed revocation")
	}
	// This path must return before accessing any live worker or issuer state.
	cold.updatePairWorkerLocked(&copied)
	if control.done != nil {
		t.Fatal("restored activation scheduled a worker")
	}
	legacy := copied
	legacy.ComposeActivation = nil
	if cold.pairActivationAllowed(&legacy) {
		t.Fatal("legacy managed decision must require a new review")
	}
	fresh, err := readComposeActivationPin(restored)
	if err != nil {
		t.Fatal(err)
	}
	reviewed := *row
	reviewed.Revision++
	reviewed.ComposeActivation = &fresh
	if !cold.pairActivationAllowed(&reviewed) || !reviewed.HandoffRevoked {
		t.Fatal("explicitly approved restored root should preserve revocation")
	}
	if err := os.Chmod(restored, 0755); err != nil {
		t.Fatal(err)
	}
	if cold.pairActivationAllowed(&reviewed) {
		t.Fatal("non-private app-data root retained authority")
	}
	if !(&nativeSharedTLS{control: control}).pairActivationAllowed(&legacy) {
		t.Fatal("native-only activation semantics changed")
	}
}
