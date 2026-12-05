package main

import (
	"errors"
	"io"
	"testing"
)

func TestNativeResumedCertificateRejectsUnrelatedOrRepeatedOptions(t *testing.T) {
	for _, argv := range [][]string{
		nil, {"--policy"}, {"--policy", "", "--stage-management"},
		{"--policy", "/unused", "--stage-management=true"},
		{"--policy", "/unused", "--stage-management", "--stage-management"},
		{"--policy", "/unused", "--management-tls-reload"},
		{"--stage-management", "--policy", "/unused"},
	} {
		if err := runACMEResumedCertificate(t.Context(), argv, io.Discard); !errors.Is(err, errACMEResumedCertificateUsage) {
			t.Fatalf("invalid arguments entered recovery: %v", err)
		}
	}
}
