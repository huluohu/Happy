package filebrowser

import "maps"

// Deliberately excludes raw legacy rows, stages, scope credentials, receipt
// evidence and blob custody identifiers. There is no transport consumer.
type dirScopedView struct {
	Nodes map[dirNodeID]dirNode
	Names map[dirFileID]string
}

// currentGeneration must come from the exact current validated store, not
// the request. A future caller must re-read that store under serialization.
func dirEncodeForCurrent(base dirFrame, req dirMoveRequest, currentGeneration uint64, receiptID, planID string) ([]byte, []byte, error) {
	if base.Generation != currentGeneration || req.Generation != currentGeneration {
		return nil, nil, invalid()
	}
	return dirEncodePair(base, req, receiptID, planID)
}

// scope is an already-resolved actor scope, not authentication. This dormant
// helper does not grant authority or infer the actor from bytes.
func dirReadForScope(raw []byte, actor dirScope) (dirScopedView, error) {
	obs, err := dirRead(raw, actor.Store)
	if err != nil || obs.Catalog == nil || obs.Catalog.Graph.Scope != actor {
		return dirScopedView{}, invalid()
	}
	g := obs.Catalog.Graph
	out := dirScopedView{Nodes: maps.Clone(g.Nodes), Names: make(map[dirFileID]string, len(g.Files))}
	for id, file := range g.Files {
		out.Names[id] = file.Name
	}
	return out, nil
}
