package main

import (
	"bytes"
	"strings"
	"testing"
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
