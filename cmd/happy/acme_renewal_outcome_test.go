package main

import (
	"bytes"
	"context"
	"errors"
	"path/filepath"
	"testing"
)

func TestACMERenewalOutcomeCLIOnlyAcceptsOnePrivatePolicy(t *testing.T) {
	p := filepath.Join(t.TempDir(), "missing-policy.json")
	for _, args := range [][]string{nil, {"--policy"}, {"--policy", ""}, {"--policy="}, {"--policy=" + p, "--check-live"},
		{"--policy", p, "--policy=" + p}, {"--address=127.0.0.1:1"}, {"--dry-run"}} {
		var out bytes.Buffer
		if err := runACMERenewalOutcome(t.Context(), args, &out); !errors.Is(err, errACMERenewalOutcomeUsage) || out.Len() != 0 {
			t.Fatalf("unexpected output or acceptance for %q: %v %q", args, err, out.String())
		}
	}
	for _, args := range [][]string{{"--policy", p}, {"--policy=" + p}} {
		var out bytes.Buffer
		if err := runACMERenewalOutcome(t.Context(), args, &out); err == nil || err.Error() != "acme_native_renewal_outcome_unavailable" || out.Len() != 0 {
			t.Fatalf("missing policy did not fail closed: %v %q", err, out.String())
		}
	}
}

func TestNativeAutoACMERenewalNoticePreservesConfirmedEarlierActivation(t *testing.T) {
	failure := errors.New("acme_auto_activation_not_confirmed")
	for _, tc := range []struct {
		name              string
		changed, canceled bool
		err               error
		want              string
	}{
		{"no renewal due", false, false, nil, ""},
		{"activation confirmed", true, false, nil, "Automatically renewed and activated the management HTTPS certificate."},
		{"failure before confirmation", false, false, failure, "Automatic management ACME renewal stopped without confirmed activation (acme_auto_activation_not_confirmed); no automatic retry."},
		{"activation followed by failure", true, false, failure, "Activated an approved management HTTPS renewal. Later renewal progress could not be confirmed (acme_auto_activation_not_confirmed); no automatic retry."},
		{"canceled before confirmation", false, true, context.Canceled, ""},
		{"canceled after confirmation", true, true, context.Canceled, "Automatically renewed and activated the management HTTPS certificate."},
		{"private error suppressed", false, false, errors.New("private detail"), "Automatic management ACME renewal stopped without confirmed activation (acme_auto_not_admitted); no automatic retry."},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := nativeAutoACMERenewalNotice(tc.changed, tc.err, tc.canceled); got != tc.want {
				t.Fatalf("notice = %q, want %q", got, tc.want)
			}
		})
	}
}
