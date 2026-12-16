//go:build linux

package main

import (
	"bytes"
	"context"
	"errors"
	"io"
	"reflect"
	"testing"

	"happy.local/happy/internal/server"
)

func TestOrdinaryTCPConfigLegacySaveEditAndStableSibling(t *testing.T) {
	ctx := context.Background()
	grants := []ordinaryTCPService{
		{ID: "alpha", RelayPort: 24441, TargetPort: 24451, Credentials: "/private/alpha"},
		{ID: "beta", RelayPort: 24442, TargetPort: 24452, Credentials: "/private/beta"},
		{ID: "spare", RelayPort: 24443, TargetPort: 24453, Credentials: "/private/spare"},
	}
	p := ordinaryTCPProfile{Services: grants}
	m, err := newOrdinaryTCPManager(ctx, &p, func(context.Context, ordinaryTCPService, io.Writer) error {
		t.Fatal("configuration unexpectedly dispatched a worker")
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	rows, err := ordinaryTCPInitialSelections(grants, "fixture-authority", nil)
	if err != nil || len(rows) != 3 || rows[0].ID != "alpha" || rows[0].Grant != "alpha" || m.Views()[0].State != "stopped" {
		t.Fatal("no sidecar did not preserve legacy configured/stopped rows", rows, err)
	}
	var saved []byte
	m.config = &ordinaryTCPConfig{authority: "fixture-authority", revision: "before", grants: grants, rows: rows,
		save: func(v []byte) error { saved = bytes.Clone(v); return nil }}
	b := m.slots[1]
	b.run = &ordinaryTCPRun{}
	b.view.State = "running"
	bView := b.view
	command := func(action, id, g, label string) server.OrdinaryTCPConfigCommand {
		return server.OrdinaryTCPConfigCommand{Actor: "owner-fixture", Session: "owner-session", Revision: m.ConfigView().Revision,
			Action: action, ID: id, Grant: g, Label: label}
	}
	for _, wrong := range []server.OrdinaryTCPConfigCommand{
		command("remove", "beta", "", ""),
		command("edit", "alpha", "beta", "copies an assigned grant"),
		command("edit", "alpha", "unauthorized", "outside owner scope"),
	} {
		if _, err := m.ReviewConfig(ctx, wrong); !errors.Is(err, errOrdinaryConfigConflict) {
			t.Fatal("active or unauthorized/duplicate selection accepted", err)
		}
	}
	apply := func(req server.OrdinaryTCPConfigCommand) server.OrdinaryTCPConfigReceipt {
		t.Helper()
		plan, err := m.ReviewConfig(ctx, req)
		if err != nil {
			t.Fatal(err)
		}
		req.Plan, req.Confirm = plan.Plan, true
		wrong := req
		wrong.Session = "other"
		if _, err := m.ChangeConfig(ctx, wrong); !errors.Is(err, errOrdinaryConfigConflict) {
			t.Fatal("cross-session plan accepted")
		}
		changed := req
		changed.Label = "not the approved label"
		if _, err := m.ChangeConfig(ctx, changed); !errors.Is(err, errOrdinaryConfigConflict) {
			t.Fatal("confirmation payload differed from plan")
		}
		out, err := m.ChangeConfig(ctx, req)
		if err != nil || out.Applied != req.Plan || out.View.Revision == req.Revision {
			t.Fatal("missing exact config receipt", err)
		}
		if _, err := m.ChangeConfig(ctx, req); !errors.Is(err, errOrdinaryConfigConflict) {
			t.Fatal("stale configuration review replayed")
		}
		if m.slots[1] != b || b.view != bView || b.run == nil {
			t.Fatal("reallocated or changed active sibling")
		}
		return out
	}
	apply(command("remove", "spare", "", ""))
	originalA := m.slots[0].view.Revision
	apply(command("edit", "alpha", "spare", "客厅"))
	apply(command("add", "next", "alpha", "旧端口"))
	if a := m.slots[0].view; a.Revision == originalA || a.RelayPort != 24443 || a.TargetPort != 24453 || a.State != "stopped" || a.Label != "客厅" {
		t.Fatal("changed selection did not reload as a newly scoped stopped worker", a)
	}
	if bytes.Contains(saved, []byte("/private")) {
		t.Fatal("credentials path leaked into selection state")
	}
	if replay, err := ordinaryTCPInitialSelections(grants, "fixture-authority", saved); err != nil || !reflect.DeepEqual(replay, m.config.rows) {
		t.Fatal("restart did not read the exact saved rows", err)
	}
	if _, err := ordinaryTCPInitialSelections(grants, "different-authority", saved); err == nil {
		t.Fatal("accepted saved selections under changed provisioning authority")
	}
	if empty, err := ordinaryTCPInitialSelections(grants, "fixture-authority", []byte(`{"version":1,"authority":"fixture-authority","rows":[]}`)); err != nil || len(empty) != 0 {
		t.Fatal("explicitly saved empty list turned back into legacy defaults")
	}
	m.slots[0].stopPending = true
	if _, err := m.ReviewConfig(ctx, command("remove", "alpha", "", "")); !errors.Is(err, errOrdinaryConfigConflict) {
		t.Fatal("A was editable before its Stop receipt finished")
	}
	m.slots[0].stopPending = false
	changedAuthority := command("remove", "alpha", "", "")
	if _, err := m.ReviewConfig(ctx, changedAuthority); err != nil {
		t.Fatal(err)
	}
	m.config.checkAuthority = func() bool { return false }
	if _, err := m.ReviewConfig(ctx, changedAuthority); !errors.Is(err, errOrdinaryConfigConflict) {
		t.Fatal("changed host grant allowed a fresh review")
	}
	m.config.checkAuthority = nil
	m.config.save = func([]byte) error { return errors.New("owned sync fixture") }
	uncertain := command("remove", "alpha", "", "")
	plan, err := m.ReviewConfig(ctx, uncertain)
	if err != nil {
		t.Fatal(err)
	}
	uncertain.Plan, uncertain.Confirm = plan.Plan, true
	if _, err := m.ChangeConfig(ctx, uncertain); !errors.Is(err, errOrdinaryConfigUnknown) || !m.ConfigView().Blocked || m.slots[1] != b {
		t.Fatal("uncertain write did not fence without changing existing workers", err)
	}
}

func TestOrdinaryTCPEditModeRequiresExplicitV2AndPrivateStore(t *testing.T) {
	if edit, err := ordinaryTCPEditMode(1, false, nil); err != nil || edit {
		t.Fatal("v1 without a registry must remain operational and immutable")
	}
	if edit, err := ordinaryTCPEditMode(2, true, nil); err != nil || !edit {
		t.Fatal("fresh version 2 must enable editing with a private store")
	}
	if _, err := ordinaryTCPEditMode(2, false, nil); err == nil {
		t.Fatal("editable mode silently fell back to unmanaged persistence")
	}
	if _, err := ordinaryTCPEditMode(1, true, []byte("already-published")); err == nil {
		t.Fatal("existing edit registry silently reopened in legacy mode")
	}
}
