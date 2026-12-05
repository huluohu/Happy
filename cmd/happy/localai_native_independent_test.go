package main

import "testing"

func TestLocalAIIndependentPrivateParserAndCrossModes(t *testing.T) {
	pair := []string{"--local-ai-engine=/private-engine", "--local-ai-model=/private-model"}
	for _, tc := range []struct {
		name string
		args []string
		want string
	}{
		{"malformed_bool_before_assets", append([]string{"-healthcheck=PRIVATE_MARKER"}, pair...), "localai_startup_conflict"},
		{"unknown_before_assets", append([]string{"-PRIVATE_MARKER"}, pair...), "localai_startup_conflict"},
		{"help_before_assets", append([]string{"-h"}, pair...), "localai_startup_conflict"},
		{"empty_identity_action", append(append([]string{}, pair...), "-identity-action="), "localai_startup_conflict"},
		{"empty_identity_input", append(append([]string{}, pair...), "-identity-input="), "localai_startup_conflict"},
		{"empty_inspection", append(append([]string{}, pair...), "-recovery-inspect="), "localai_startup_conflict"},
		{"mcp_before_assets", append([]string{"-mcp-stdio", "-mcp-credential-fd=3"}, pair...), "mcp_stdio_conflict"},
		{"mcp_after_assets", append(append([]string{}, pair...), "-mcp-stdio", "-mcp-credential-file=/PRIVATE_MARKER"), "mcp_stdio_conflict"},
		{"malformed_mcp_mode", append(append([]string{}, pair...), "-mcp-stdio=PRIVATE_MARKER"), "mcp_stdio_conflict"},
	} {
		t.Run(tc.name, func(t *testing.T) { localAINativeFailureCase(t, tc.args, tc.want) })
	}
}
