package native

import (
	"context"
	"encoding/json"
	"os"
	"path"
	"strings"
	"testing"
)

// The vocabulary comes from every production terminal writer and Spec 8.2,
// not inferred from a successful parse of root-private transaction metadata.
func TestTerminalStatusClosedVocabulary(t *testing.T) {
	tx := Transaction{Format: "happy-transaction-v1", ID: "terminal-vocabulary", Owner: goodOwner(), Attempts: []Attempt{}}
	for _, status := range []string{"", "installed_initialization_required", "running_management_ready", "stopped_same_release", "installed_stopped", "aborted_before_candidate", "removed_data_retained"} {
		t.Run("legal-"+status, func(t *testing.T) {
			tx.TerminalStatus = status
			if e := validateRecord("transaction.json", mustJSON(tx)); e != nil {
				t.Fatal("legal status refused", e)
			}
		})
	}
	for i, status := range []string{"completed", "boot_restore_pending", "private-sentinel-token@business.example", "running_management_ready\nprivate-sentinel"} {
		t.Run([]string{"unknown", "phase-not-terminal", "private", "newline"}[i], func(t *testing.T) {
			tx.TerminalStatus = status
			e := validateRecord("transaction.json", mustJSON(tx))
			if e == nil {
				t.Fatal("unknown terminal status accepted")
			}
			if strings.Contains(e.Error(), status) {
				t.Fatal("private status reflected in validation error")
			}
		})
	}
	tx.TerminalStatus = "installed_stopped"
	for i, value := range []any{nil, 42, true, []string{"private-sentinel"}, map[string]string{"private": "sentinel"}} {
		t.Run([]string{"null", "number", "bool", "array", "object"}[i], func(t *testing.T) {
			var record map[string]any
			_ = json.Unmarshal(mustJSON(tx), &record)
			record["terminalStatus"] = value
			raw, _ := json.Marshal(record)
			if e := validateRecord("transaction.json", raw); e == nil {
				t.Fatal("wrong terminal type accepted")
			}
		})
	}
}
func TestDiagnosticsAndReconcileRejectUnknownTerminalWithoutEcho(t *testing.T) {
	const sentinel = "private-sentinel-token@business.example"
	for _, branch := range []string{"pending", "archived", "running", "retained"} {
		t.Run(branch, func(t *testing.T) {
			h, _ := retainedFixture(t)
			if branch == "running" {
				if _, e := Start(context.Background(), h, false); e != nil {
					t.Fatal(e)
				}
			}
			if branch == "retained" {
				if _, e := Uninstall(context.Background(), h); e != nil {
					t.Fatal(e)
				}
			}
			id := publicGate(t, h.transitionHost).TransactionID
			source := path.Join(ProductionPaths().Control, "transactions", id+".json")
			raw, e := readBounded(h.fs, source, transactionLimit)
			if e != nil {
				t.Fatal(e)
			}
			var tx Transaction
			if e = decodeClosed(raw, transactionLimit, &tx); e != nil {
				t.Fatal(e)
			}
			tx.TerminalStatus = sentinel
			target := source
			if branch == "pending" {
				target = path.Join(ProductionPaths().Control, "transaction.json")
			}
			local, _ := h.fs.resolve(target)
			if e = os.WriteFile(local, mustJSON(tx), 0600); e != nil {
				t.Fatal(e)
			}
			h.events = nil
			h.fs.events = nil
			for _, operation := range []string{"diagnose", "reconcile"} {
				var out Outcome
				var err error
				if operation == "diagnose" {
					out, err = Diagnose(context.Background(), h)
				} else {
					out, err = Reconcile(context.Background(), h, id)
				}
				raw, _ := json.Marshal(out)
				message := string(raw)
				if err != nil {
					message += err.Error()
				}
				if strings.Contains(message, sentinel) {
					t.Errorf("%s reflected unknown private status", operation)
				}
				if err == nil {
					t.Errorf("%s accepted unknown terminal status", operation)
				}
			}
			assertReadOnly(t, h)
		})
	}
}
