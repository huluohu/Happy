//go:build linux && happy_managed_stcp_helper

package frpingress

import (
	"context"
	"net"
	"sync"

	frpcfg "github.com/fatedier/frp/pkg/config/v1"
	frps "github.com/fatedier/frp/server"
	"github.com/fatedier/frp/server/visitor"
)

// runOrdinaryManagedHelper is invoked by the explicit reviewed helper
// bootstrap. The stock Happy binary lacks this file and still launches the
// pinned external frps. The package does not provide a metadata fallback.
func runOrdinaryManagedHelper(ctx context.Context, cfg *frpcfg.ServerConfig, manager *ordinaryManager,
	approved, measured ordinaryAuthorityPins, manifest ordinaryHelperManifest, bound func() error) error {
	manifest.routes = append([]ordinaryAuthorityRoute(nil), manifest.routes...)
	manifest.frpNames = append([]string(nil), manifest.frpNames...)
	pin, err := manifest.seal()
	if err != nil || pin != approved.manifest || pin != measured.manifest || ctx == nil || ctx.Err() != nil {
		return ErrRetirementUnavailable
	}
	roster, err := manifest.vendorRoster()
	if err != nil {
		return err
	}
	// Successful registrations are bounded by the immutable roster. Rejected
	// attempts leave no association, and the exact callback owns no file I/O.
	var witnesses sync.Map // map[*ordinaryControlEvidence]*frps.ManagedSTCPCompletion
	current := func(ev *ordinaryControlEvidence) bool {
		v, ok := witnesses.Load(ev)
		if !ok {
			return false
		}
		control := v.(*frps.ManagedSTCPCompletion)
		leaf, generation, life, ok := control.VerifiedManagedBinding()
		return ok && life != nil && life.Err() == nil && leaf == ev.principal && generation == ev.generation
	}
	auth, err := newOrdinaryAuthority(manager, approved, measured, manifest.routes, current)
	if err != nil {
		return err
	}
	// startManagedSTCP invokes this only after satisfying ordinary stock login
	// and verified TLS identity plus locally approved connector route selection.
	project := func(control *frps.ManagedSTCPCompletion, route [32]byte) (visitor.STCPAdmission, error) {
		leaf, generation, life, ok := control.VerifiedManagedBinding()
		if !ok || life == nil || life.Err() != nil {
			return nil, ErrRetirementUnavailable
		}
		ev := &ordinaryControlEvidence{principal: leaf, generation: generation, live: life}
		witnesses.Store(ev, control)
		reviewed, err := auth.approveStockBinding(route, ev)
		if err != nil {
			witnesses.Delete(ev)
			return nil, err
		}
		admit, err := auth.resolveStockBinding(reviewed, ev)
		if err != nil {
			witnesses.Delete(ev)
			return nil, err
		}
		return func(front net.Conn) (visitor.STCPStream, error) {
			stream, err := admit(front)
			if err != nil {
				return nil, err
			}
			return stream, nil
		}, nil
	}
	rows := make([]frps.ManagedSTCPRoute, len(roster))
	for i, item := range roster {
		rows[i] = frps.ManagedSTCPRoute(item)
	}
	return frps.RunManagedSTCP(ctx, cfg, rows, bound, project)
}
