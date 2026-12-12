//go:build linux && happy_managed_stcp_owner

package main

import (
	"context"
	"flag"
	"happy.local/happy/internal/frpingress"
	"happy.local/happy/internal/server"
	"path/filepath"
)

var managedSTCPRoot = flag.String("frp-managed-stcp-dir", "", "private pre-approved local STCP installation directory")
var managedSTCPPin = flag.String("frp-managed-stcp-sha256", "", "reviewed approved.json SHA-256")

var managedSTCPPreparePins = flag.String("frp-managed-stcp-prepare-pins", "", "prepare only: comma-separated SHA-256 of helper, ca.crt, server.crt, a.crt, b.crt (DER for certificates); place these certificates, matching server.key and token in the private directory as 0600 files")

func configureOwnerSTCP(ctx context.Context, h *server.Server, data string, native bool) (func(), error) {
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
	m, e := frpingress.OpenManagedSTCPOwner(ctx, *managedSTCPRoot, *managedSTCPPin)
	if e != nil {
		return nil, frpingress.ErrRetirementUnavailable
	}
	h.ConfigureManagedSTCP(m)
	return m.Close, nil
}
