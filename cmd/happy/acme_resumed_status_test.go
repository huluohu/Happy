package main

import (
	"errors"
	"io"
	"testing"
)

func TestNativeResumedStatusRejectsMixedArguments(t *testing.T) {
	for _, argv := range [][]string{
		nil, {"--policy="}, {"--policy"}, {"--policy=", "/unused"},
		{"--other", "/never-opened"}, {"--policy", "/never-opened", "--management-acme-watch"},
		{"/unexpected", "--policy=/never-opened"},
	} {
		if err := runACMEResumedStatus(t.Context(), argv, io.Discard); !errors.Is(err, errACMEResumedStatusUsage) {
			t.Fatal("mixed arguments entered native order status path", err)
		}
	}
}
