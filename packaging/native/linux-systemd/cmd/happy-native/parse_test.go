package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"happy.local/happy/packaging/native/linux-systemd/internal/native"
	"os"
	"testing"
)

func TestCLIParseFiniteCommands(t *testing.T) {
	valid := [][]string{{"preflight", "--operation", "install", "--bundle", "b", "--bundle-sha256", "h", "--service-user", "happy", "--reuse-retained", "original"}, {"preflight", "--operation", "install", "--bundle", "b", "--bundle-sha256", "hash"}, {"preflight", "--operation", "upgrade", "--bundle", "b", "--bundle-sha256", "hash"}, {"install", "--bundle", "b", "--bundle-sha256", "hash", "--service-user", "happy"}, {"install", "--bundle", "b", "--bundle-sha256", "hash", "--service-user", "happy", "--reuse-retained", "install-1"}, {"start"}, {"start", "--enable-at-boot"}, {"stop"}, {"upgrade", "--bundle", "b", "--bundle-sha256", "hash"}, {"uninstall"}, {"diagnose"}, {"reconcile", "--transaction", "tx-1"}, {"settle", "--transaction", "tx-1", "--action", "leave-stopped"}, {"settle", "--transaction", "tx-1", "--action", "finish-install", "--bundle", "b", "--bundle-sha256", "hash"}, {"service-check"}, {"bundle", "--inventory", "i", "--release-id", "r1", "--release-sequence", "1", "--out", "o"}}
	for _, args := range valid {
		c, e := parseCommand(args)
		if e != nil {
			t.Errorf("%v: %v", args, e)
		}
		if args[0] == "preflight" && c.Operation != args[2] {
			t.Fatal("operation lost")
		}
		if len(args) == 2 && args[1] == "--enable-at-boot" && !c.EnableAtBoot {
			t.Fatal("boot flag lost")
		}
	}
	invalid := [][]string{{"preflight", "--operation", "upgrade", "--bundle", "b", "--bundle-sha256", "h", "--reuse-retained", "original"}, nil, {"unknown"}, {"start", "--enable"}, {"start", "--bundle", "b"}, {"preflight", "--bundle", "b", "--bundle-sha256", "h"}, {"preflight", "--operation", "erase", "--bundle", "b", "--bundle-sha256", "h"}, {"stop", "--enable-at-boot"}, {"reconcile"}, {"reconcile", "--transaction", "../tx"}, {"settle", "--transaction", "tx-1", "--action", "erase"}, {"settle", "--transaction", "tx-1", "--action", "leave-stopped", "--bundle", "b", "--bundle-sha256", "h"}, {"uninstall", "--purge"}, {"service-check", "extra"}, {"install", "--bundle", "b", "--bundle-sha256", "h"}}
	for _, args := range invalid {
		if _, e := parseCommand(args); e == nil {
			t.Error("accepted invalid command", args)
		}
	}
}
func TestUpgradePreflightRejectsExplicitOwnerOverride(t *testing.T) {
	base := []string{"preflight", "--operation", "upgrade", "--bundle", "unused-owned-fixture", "--bundle-sha256", "pin"}
	if _, err := parseCommand(base); err != nil {
		t.Fatal("preflight of the installed owner refused", err)
	}
	for _, value := range []string{"another-service-owner", ""} {
		args := append(append([]string(nil), base...), "--service-user", value)
		var out bytes.Buffer
		if got := run(args, &out); got != 2 || out.Len() != 0 {
			t.Fatalf("owner override must be refused before host access: exit=%d report=%q", got, out.String())
		}
	}
}

func TestCLIOutcomeClassification(t *testing.T) {
	for _, tc := range []struct {
		name string
		out  native.Outcome
		err  error
		want int
	}{{"success", native.Outcome{Operation: "stop", Status: "stopped_same_release"}, nil, 0}, {"refusal", native.Outcome{Status: "refused"}, errors.New("denied"), 3}, {"unavailable", native.Outcome{Status: "unavailable"}, native.ErrUnavailable, 3}, {"known-partial", native.Outcome{Status: "install_partial"}, errors.New("known rejection"), 4}, {"typed-unknown", native.Outcome{Status: "stop_partial"}, fmt.Errorf("wrapper: %w", native.ErrOutcomeUnknown), 5}, {"text-is-not-type", native.Outcome{Status: "install_partial"}, errors.New("outcome_unknown"), 4}, {"known-change-type", native.Outcome{Status: "refused"}, fmt.Errorf("wrapped: %w", native.ErrChangesApplied), 4}, {"unknown-priority", native.Outcome{Status: "install_partial"}, errors.Join(native.ErrChangesApplied, native.ErrOutcomeUnknown), 5}} {
		t.Run(tc.name, func(t *testing.T) {
			if got := commandExitCode(tc.out, tc.err); got != tc.want {
				t.Fatalf("exit=%d want=%d", got, tc.want)
			}
		})
	}
	var b bytes.Buffer
	out := native.Outcome{Operation: "stop", Status: "stop_partial", AllowedActions: []native.SettlementAction{}}
	if got := emitOutcome(&b, out, fmt.Errorf("lost response: %w", native.ErrOutcomeUnknown)); got != 5 || !bytes.Contains(b.Bytes(), []byte(`"status":"stop_unknown"`)) {
		t.Fatalf("%d %s", got, b.String())
	}
}

func TestCLIStopIntentFailureClassification(t *testing.T) {
	for _, tc := range []struct {
		name, status string
		err          error
		want         int
	}{
		{"before-write", "refused", errors.New("record create refused"), 3},
		{"created-unpublished", "stop_partial", native.ErrChangesApplied, 4},
		{"sync-unknown", "stop_unknown", errors.Join(native.ErrChangesApplied, native.ErrOutcomeUnknown), 5},
	} {
		t.Run(tc.name, func(t *testing.T) {
			out := native.Outcome{Operation: "stop", Status: tc.status, AllowedActions: []native.SettlementAction{}}
			var b bytes.Buffer
			if got := emitOutcome(&b, out, tc.err); got != tc.want {
				t.Fatalf("exit=%d want=%d", got, tc.want)
			}
			if !bytes.Contains(b.Bytes(), []byte(`"allowedActions":[]`)) || !bytes.Contains(b.Bytes(), []byte(`"transactionID":""`)) {
				t.Fatal("advertised an unpublished transaction", b.String())
			}
		})
	}
}

func TestCLIUpgradeUnresolvedControllerContract(t *testing.T) {
	raw, e := os.ReadFile("../../internal/native/testdata/upgrade-unresolved-outcome.json")
	if e != nil {
		t.Fatal(e)
	}
	var out native.Outcome
	if e = json.Unmarshal(raw, &out); e != nil {
		t.Fatal(e)
	}
	for _, unknown := range []bool{false, true} {
		err := errors.Join(native.ErrChangesApplied, errors.New("private inspection detail"))
		want := 4
		code := "upgrade_unresolved_jobs"
		if unknown {
			err = errors.Join(err, native.ErrOutcomeUnknown)
			want = 5
			code = "outcome_unknown"
		}
		var b bytes.Buffer
		if exit := emitOutcome(&b, out, err); exit != want {
			t.Fatal(exit, want)
		}
		var emitted native.Outcome
		if e = json.Unmarshal(b.Bytes(), &emitted); e != nil {
			t.Fatal(e)
		}
		if emitted.Code != code || emitted.TransactionID != out.TransactionID || bytes.Contains(b.Bytes(), []byte("private inspection")) {
			t.Fatal(b.String())
		}
	}
}

func TestCLIInstallNSSPolicyRefusalIsFixedAndRemainsExit3(t *testing.T) {
	for _, operation := range []string{"preflight", "install"} {
		var b bytes.Buffer
		out := native.Outcome{Operation: operation, Status: "refused", Code: "account_source_not_exclusively_local", AllowedActions: []native.SettlementAction{}}
		if got := emitOutcome(&b, out, errors.New("private profile, synthetic account and filesystem path")); got != 3 {
			t.Fatalf("exit=%d", got)
		}
		var got native.Outcome
		if e := json.Unmarshal(b.Bytes(), &got); e != nil || got.Operation != operation || got.Status != "refused" ||
			got.Code != "account_source_not_exclusively_local" || got.TransactionID != "" || len(got.AllowedActions) != 0 ||
			bytes.Contains(b.Bytes(), []byte("private profile")) || bytes.Contains(b.Bytes(), []byte("synthetic account")) {
			t.Fatal("unexpected or sensitive refusal response", e)
		}
	}
}
