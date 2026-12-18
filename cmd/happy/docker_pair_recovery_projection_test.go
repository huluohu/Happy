package main

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"happy.local/happy/internal/core"
	"happy.local/happy/internal/identity"
)

func TestDockerPairRecoveryProjectionRefusalHasNoOutput(t *testing.T) {
	for _, row := range []struct {
		arguments []string
		input     string
	}{
		{arguments: []string{"--apply"}, input: "{}"},
		{input: `{"owner":"not a supported field"}`},
		{input: `{"username":"fixture","password":"fixture-only"}`},
		{input: "{} {}"},
	} {
		var output bytes.Buffer
		err := runDockerPairRecoveryProjection(row.arguments, strings.NewReader(row.input), &output)
		if err == nil || err.Error() != "docker_pair_recovery_projection_refused" || output.Len() != 0 {
			t.Fatal("invalid projection revealed output or was accepted")
		}
	}
}

func TestDockerPairRecoveryProjectionPreflightEmitsOnlyFixedProof(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "private-state")
	if err := os.Mkdir(dir, 0700); err != nil {
		t.Fatal(err)
	}
	statePath := filepath.Join(dir, "state.json")
	policyRaw := []byte(`{"version":1,"source":"owned projection fixture","license":"CC0","entries":["blocked test value"]}`)
	policy, err := identity.ParsePasswordPolicy(policyRaw)
	if err != nil {
		t.Fatal(err)
	}
	local, err := core.OpenLocalIdentity(statePath, policy)
	if err != nil {
		t.Fatal(err)
	}
	const password = "synthetic fixture administrator password"
	draft, err := local.Preview(core.LocalIdentityDraft{Operation: "initialize", Username: "fixture-owner", DisplayName: "Owner"}, password)
	if err == nil {
		_, err = local.Execute(draft.ID, true)
	}
	local.Close()
	if err != nil {
		t.Fatal(err)
	}
	gateway, err := core.OpenWithOptions(statePath, core.OpenOptions{})
	if err != nil {
		t.Fatal(err)
	}
	owner, err := gateway.AuthenticateIdentity("fixture-owner", password, core.NewID())
	gateway.Close()
	if err != nil {
		t.Fatal(err)
	}
	read := func(path string) []byte {
		b, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	state := read(statePath)
	registration, err := json.Marshal(struct {
		Store string `json:"store"`
		Owner string `json:"owner"`
		Epoch string `json:"epoch"`
		Media string `json:"mediaRoot"`
	}{"fs-" + strings.Repeat("1", 32), owner.Actor, owner.IdentityEpoch, "/var/lib/happy-storage"})
	if err != nil {
		t.Fatal(err)
	}
	old, oldCA, _ := nativeManagementTLSFixture(t, t.TempDir())
	fresh, freshCA, _ := nativeManagementTLSFixture(t, t.TempDir())
	var oldMaterial struct {
		Certificate string `json:"certificatePEM"`
	}
	if err := json.Unmarshal(read(old), &oldMaterial); err != nil {
		t.Fatal(err)
	}
	request := map[string]any{
		"state": state, "marker": read(statePath + ".identity-required"), "registration": registration,
		"oldCert": []byte(oldMaterial.Certificate), "oldCA": read(oldCA), "tls": read(fresh),
		"ca": read(freshCA), "policy": policyRaw,
	}

	call := func() (string, error) {
		t.Helper()
		payload, err := json.Marshal(request)
		if err != nil {
			t.Fatal(err)
		}
		var output bytes.Buffer
		err = runDockerPairRecoveryProjection([]string{"--preflight"}, bytes.NewReader(payload), &output)
		return output.String(), err
	}
	if out, err := call(); err != nil || out != "docker_pair_restore_profile_confirmed\n" {
		t.Fatal("valid dry fixture did not emit the fixed proof", err)
	}
	for key, value := range map[string]any{"password": password, "policy": []byte("{}"), "ca": read(oldCA)} {
		original, present := request[key]
		request[key] = value
		if out, err := call(); err == nil || out != "" {
			t.Fatalf("dry fixture unexpectedly emitted output for %s", key)
		}
		if present {
			request[key] = original
		} else {
			delete(request, key)
		}
	}
	// A real approved local owner, archived TLS witness and fresh TLS pair
	// are required even though this mode can emit only inert app bytes.
	request["username"], request["password"] = "fixture-owner", password
	project := func(args []string) (string, error) {
		t.Helper()
		data, err := json.Marshal(request)
		if err != nil {
			t.Fatal(err)
		}
		var out bytes.Buffer
		err = runDockerPairRecoveryProjection(args, bytes.NewReader(data), &out)
		return out.String(), err
	}
	if out, err := project([]string{"--mounted-import-only"}); err == nil || out != "" {
		t.Fatal("mounted-only mode accepted the ordinary profile")
	}
	request["registration"] = bytes.Replace(registration, []byte(`"mediaRoot"`),
		[]byte(`"largeMediaProfile":"mounted-media-v1","mediaRoot"`), 1)
	if out, err := project(nil); err == nil || out != "" {
		t.Fatal("ordinary activation projector accepted V9")
	}
	if out, err := project([]string{"--mounted-import-only"}); err != nil || out == string(state) ||
		!json.Valid([]byte(out)) || strings.Contains(out, "privateKeyPEM") {
		t.Fatalf("valid V9 owner did not get an inert fresh projection: %v", err)
	}
	request["password"] = "wrong password"
	if out, err := project([]string{"--mounted-import-only"}); err == nil || out != "" {
		t.Fatal("mounted projection emitted bytes for the wrong original password")
	}
	if !bytes.Equal(state, read(statePath)) {
		t.Fatal("projection mutated the archived source fixture")
	}
}
