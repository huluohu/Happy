//go:build linux && (happy_managed_stcp_owner || !happy_managed_stcp_helper)

package main

import (
	"context"
	"flag"
	"path/filepath"

	"happy.local/happy/internal/frpingress"
)

var managedSTCPRoot = flag.String("frp-managed-stcp-dir", "", "private pre-approved local STCP installation directory")
var managedSTCPPin = flag.String("frp-managed-stcp-sha256", "", "reviewed approved.json SHA-256")

var managedSTCPPreparePins = flag.String("frp-managed-stcp-prepare-pins", "", "prepare only: comma-separated SHA-256 of helper, ca.crt, server.crt, a.crt, b.crt (DER for certificates); place these certificates, matching server.key and token in the private directory as 0600 files")

var managedSTCPResumePin string

func init() {
	flag.Func("frp-managed-stcp-resume-sha256", "resume only: independently retained original post-retirement ledger SHA-256", func(pin string) error {
		if managedSTCPResumePin != "" || len(pin) != 64 {
			return frpingress.ErrRetirementUnavailable
		}
		managedSTCPResumePin = pin
		return nil
	})
}

// Only the native HTTPS owner wires these opt-in routes. The executable
// that hosts the patched relay remains a separate, independently pinned file.
type managedSTCPRegistrar interface {
	ConfigureManagedSTCP(*frpingress.ManagedSTCPOwner)
	ConfigureManagedSTCPPreparation(*frpingress.ManagedSTCPPreparation)
}

func configureOwnerSTCP(ctx context.Context, h managedSTCPRegistrar, data string, native bool) (func(), error) {
	if managedSTCPResumePin != "" && (*managedSTCPPin == "" || *managedSTCPPreparePins != "") {
		return nil, frpingress.ErrRetirementUnavailable
	}
	if *managedSTCPRoot == "" && *managedSTCPPin == "" && *managedSTCPPreparePins == "" {
		return func() {}, nil
	}
	if !native || *managedSTCPRoot == "" || !outsideMCPManagementData(filepath.Join(*managedSTCPRoot, "approved.json"), data) {
		return nil, frpingress.ErrRetirementUnavailable
	}
	if *managedSTCPPreparePins != "" {
		if *managedSTCPPin != "" {
			return nil, frpingress.ErrRetirementUnavailable
		}
		prepare, e := frpingress.OpenManagedSTCPPreparation(ctx, *managedSTCPRoot, *managedSTCPPreparePins)
		if e != nil {
			return nil, frpingress.ErrRetirementUnavailable
		}
		h.ConfigureManagedSTCPPreparation(prepare)
		return prepare.Close, nil
	}
	var m *frpingress.ManagedSTCPOwner
	var e error
	if managedSTCPResumePin != "" {
		m, e = frpingress.OpenManagedSTCPResume(ctx, *managedSTCPRoot, *managedSTCPPin, managedSTCPResumePin)
	} else {
		m, e = frpingress.OpenManagedSTCPOwner(ctx, *managedSTCPRoot, *managedSTCPPin)
	}
	if e != nil {
		return nil, frpingress.ErrRetirementUnavailable
	}
	h.ConfigureManagedSTCP(m)
	return m.Close, nil
}
