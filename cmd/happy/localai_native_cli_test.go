package main

import (
	"context"
	"os"
	"os/exec"
	"testing"
	"time"
)

func TestLocalAINativeConflictsBeforePrivateIO(t *testing.T) {
	pair := []string{"-local-ai-engine=/private-ai-engine-marker", "-local-ai-model=/private-ai-model-marker"}
	cases := [][]string{
		{pair[0]}, {pair[1]}, {"-local-ai-engine=", pair[1]}, {"-local-ai-engine=relative", pair[1]},
		{pair[0], pair[0], pair[1]}, {pair[0], pair[1], pair[1]},
		{"extra", pair[0], pair[1]}, {"--", pair[0], pair[1]},
		{pair[0], pair[1], "-healthcheck=false"},
		{pair[0], pair[1], "-identity-action=initialize-interactive"},
		{pair[0], pair[1], "-recovery-inspect=/private-ai-inspect-marker"},
		{pair[0], pair[1], "-acme-prepare-input=/private-ai-prepare-marker"},
		{pair[0], pair[1], "-container-bind="},
		{pair[0], pair[1], "-container-management-network="},
		{pair[0], pair[1], "-listen=localhost:16666"},
		{pair[0], pair[1], "-listen=127.0.0.2:16666"},
		{pair[0], pair[1], "-listen=127.0.0.1:016666"},
		{pair[0], pair[1], "-listen=127.0.0.1:1023"},
		{pair[0], pair[1], "-listen=127.0.0.1:65536"},
		{pair[0], pair[1], "-h"}, {pair[0], pair[1], "-unknown-ai-private-marker=not-logged"},
	}
	for i, args := range cases {
		t.Run(string(rune('a'+i)), func(t *testing.T) { localAINativeFailureCase(t, args, "localai_startup_conflict") })
	}
}

func TestLocalAINativeMissingAssetsBeforeState(t *testing.T) {
	localAINativeFailureCase(t, []string{"-local-ai-engine=/missing-owned-engine", "-local-ai-model=/missing-owned-model"}, "localai_startup_unavailable")
}

func localAINativeFailureCase(t *testing.T, args []string, want string) {
	t.Helper()
	dir := t.TempDir()
	ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
	defer cancel()
	argv := append([]string{"-test.run=^TestRcloneCLIHelperProcess$", "--"}, args...)
	cmd := exec.CommandContext(ctx, os.Args[0], argv...)
	cmd.Dir = dir
	cmd.Env = append(os.Environ(), "HAPPY_TEST_RCLONE_CLI=1")
	out, err := cmd.CombinedOutput()
	if ctx.Err() != nil || err == nil || string(out) != want {
		t.Fatalf("private admission: err=%v output=%q", err, out)
	}
	entries, err := os.ReadDir(dir)
	if err != nil || len(entries) != 0 {
		t.Fatal("admission touched state")
	}
}

func TestLocalAIResponseProfileUsesExistingAdmission(t *testing.T) {
	pair := []string{"-local-ai-engine=/missing-owned-engine", "-local-ai-model=/missing-owned-model"}
	for _, profile := range []string{"brief", "standard"} {
		t.Run(profile, func(t *testing.T) {
			localAINativeFailureCase(t, append([]string{"-local-ai-response-profile=" + profile}, pair...), "localai_startup_unavailable")
		})
	}
	for _, args := range [][]string{
		{"-local-ai-response-profile=brief"},
		append([]string{"-local-ai-response-profile="}, pair...),
		append([]string{"-local-ai-response-profile=other"}, pair...),
		append([]string{"-local-ai-response-profile=brief", "-local-ai-response-profile=standard"}, pair...),
	} {
		localAINativeFailureCase(t, args, "localai_startup_conflict")
	}
}

func TestLocalAIEndpointInvalidConfigurationClosesBeforeStartup(t *testing.T) {
	for _, args := range [][]string{
		{"-local-ai-endpoint-port=11434"},
		{"-local-ai-endpoint-model=fixture"},
		{"-local-ai-endpoint-port=https://localhost:11434", "-local-ai-endpoint-model=fixture"},
		{"-local-ai-endpoint-port=11434", "-local-ai-endpoint-model=invalid/model"},
		{"-local-ai-endpoint-port=11434", "-local-ai-endpoint-model=fixture", "-local-ai-engine=/owned/engine", "-local-ai-model=/owned/model"},
	} {
		localAINativeFailureCase(t, args, "localai_startup_conflict")
	}
}
