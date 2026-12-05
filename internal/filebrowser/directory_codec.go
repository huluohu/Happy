package filebrowser

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"reflect"
	"unicode/utf8"

	"happy.local/happy/internal/jsonbound"
)

// No Store, wire or startup path consumes this codec. The medium is a closed
// proposal; validated bytes are evidence only, never authority or a write grant.
const dirSchema = 3
const dirMaxHistory = 16
const dirReserve = 256

type dirEdge struct {
	ReceiptID        string         `json:"receiptId"`
	PlanID           string         `json:"planId"`
	Request          dirMoveRequest `json:"request"`
	PreviousDigest   string         `json:"previousDigest"`
	Predecessor      string         `json:"predecessor"`
	PlanDigest       string         `json:"planDigest"`
	BaseGeneration   uint64         `json:"baseGeneration"`
	ResultGeneration uint64         `json:"resultGeneration"`
	ResultVersion    uint64         `json:"resultVersion"`
}

type dirFrame struct {
	Schema     int             `json:"schema"`
	Phase      string          `json:"phase"`
	Generation uint64          `json:"generation"`
	Legacy     json.RawMessage `json:"legacy"`
	Graph      dirGraph        `json:"graph"`
	History    []dirEdge       `json:"history"`
	Pending    *dirEdge        `json:"pending"`
}

type dirObservation struct {
	State        string
	Catalog      *dirFrame
	LastVerified *dirGraph
	Unknown      *dirEdge
}

func dirHash(raw []byte) string { v := sha256.Sum256(raw); return hex.EncodeToString(v[:]) }
func dirJSONHash(value any) string {
	raw, e := json.Marshal(value)
	if e != nil {
		return ""
	}
	return dirHash(raw)
}
func dirDigest(d dirEdge, raw []byte) string {
	d.PlanDigest = ""
	return dirJSONHash(struct {
		Domain, Legacy string
		Edge           dirEdge
	}{"happy.files.directory.move.v1", dirHash(raw), d})
}
func dirOriginal(raw []byte) bool {
	encoded, e := json.Marshal(json.RawMessage(raw))
	return e == nil && bytes.Equal(raw, encoded)
}

func dirEncodePair(base dirFrame, req dirMoveRequest, receiptID, planID string) ([]byte, []byte, error) {
	if base.Phase != "committed" || req.Generation != base.Generation || base.Generation > MaxSafeInteger-2 || len(base.History) >= dirMaxHistory || dirValidateFrame(base, base.Graph.Scope.Store) != nil {
		return nil, nil, invalid()
	}
	bound, e := dirBindSnapshot(base.Graph)
	if e != nil {
		return nil, nil, e
	}
	next, e := dirMove(bound, req)
	if e != nil {
		return nil, nil, e
	}
	prev := ""
	if len(base.History) > 0 {
		prev = base.History[len(base.History)-1].PlanDigest
	}
	edge := dirEdge{ReceiptID: receiptID, PlanID: planID, Request: req, PreviousDigest: prev, Predecessor: dirJSONHash(base.Graph),
		BaseGeneration: base.Generation, ResultGeneration: base.Generation + 2, ResultVersion: next.Version}
	edge.PlanDigest = dirDigest(edge, base.Legacy)
	pending := base
	pending.Phase = "prepared"
	pending.Generation++
	pending.Pending = &edge
	terminal := base
	terminal.Generation += 2
	terminal.Graph = next
	terminal.History = append(append([]dirEdge{}, base.History...), edge)
	if dirValidateFrame(pending, base.Graph.Scope.Store) != nil || dirValidateFrame(terminal, base.Graph.Scope.Store) != nil {
		return nil, nil, invalid()
	}
	a, e := json.Marshal(pending)
	if e != nil {
		return nil, nil, e
	}
	b, e := json.Marshal(terminal)
	if e != nil {
		return nil, nil, e
	}
	if !dirFitsPair(a, b, MaxIndexBytes) {
		return nil, nil, invalid()
	}
	return a, b, nil
}

func dirFitsPair(a, b []byte, limit int) bool {
	return limit >= dirReserve && limit <= MaxIndexBytes && len(a) > 0 && len(b) > 0 && len(a) <= limit-dirReserve && len(b) <= limit-dirReserve
}

func dirRead(raw []byte, store string) (dirObservation, error) {
	fail := func() (dirObservation, error) { return dirObservation{State: "unavailable"}, invalid() }
	if len(raw) == 0 || len(raw) > MaxIndexBytes-dirReserve || !utf8.Valid(raw) || !jsonbound.ValidUnicodeEscapes(raw) {
		return fail()
	}
	var f dirFrame
	if json.Unmarshal(raw, &f) != nil {
		return fail()
	}
	// Exact canonical outer bytes reject shape drift and ambiguous JSON. Inner
	// legacy bytes are retained as-is and separately use the old closed decoder.
	exact, e := json.Marshal(f)
	if e != nil || !bytes.Equal(exact, raw) || dirValidateFrame(f, store) != nil {
		return fail()
	}
	if f.Phase == "prepared" {
		return dirObservation{State: "fenced", LastVerified: &f.Graph, Unknown: f.Pending}, nil
	}
	return dirObservation{State: "committed", Catalog: &f}, nil
}

func dirValidateFrame(f dirFrame, store string) error {
	if f.Schema != dirSchema || f.Generation > MaxSafeInteger || f.Graph.Scope.Store != store || !dirOriginal(f.Legacy) || f.History == nil || len(f.History) > dirMaxHistory {
		return invalid()
	}
	verified, e := ValidateImage(f.Legacy, store)
	if e != nil {
		return e
	}
	legacy := verified.image
	if len(legacy.Intents) != 0 || dirValidate(f.Graph) != nil {
		return invalid()
	}
	count := len(f.History)
	if f.Pending != nil {
		count++
		if count > dirMaxHistory {
			return invalid()
		}
	}
	if len(legacy.Receipts)+count > MaxReceiptsTotal {
		return invalid()
	}
	sc := f.Graph.Scope
	own := count
	receiptIDs, planIDs := map[string]bool{}, map[string]bool{}
	for _, r := range legacy.Receipts {
		if r.Owner == sc.Owner && r.Epoch == sc.Epoch {
			own++
		}
		receiptIDs[r.Receipt.ID] = true
		planIDs[r.Receipt.PlanID] = true
	}
	if own > MaxReceiptsPerOwner {
		return invalid()
	}
	physical, version, previous := legacy.Generation, legacy.CatalogVersion, ""
	check := func(d dirEdge) bool {
		if !validID(d.ReceiptID, "r-") || !validID(d.PlanID, "p-") || receiptIDs[d.ReceiptID] || planIDs[d.PlanID] ||
			d.Request.Scope != sc || d.Request.Generation != physical || d.BaseGeneration != physical || physical > MaxSafeInteger-2 ||
			d.ResultGeneration != physical+2 || d.Request.Version != version || version >= MaxSafeInteger ||
			d.ResultVersion != version+1 || d.PreviousDigest != previous || !lowerHex(d.Predecessor, 64) || d.PlanDigest != dirDigest(d, f.Legacy) {
			return false
		}
		receiptIDs[d.ReceiptID] = true
		planIDs[d.PlanID] = true
		return true
	}
	for _, d := range f.History {
		if !check(d) {
			return invalid()
		}
		physical, version, previous = d.ResultGeneration, d.ResultVersion, d.PlanDigest
	}
	switch f.Phase {
	case "committed":
		if f.Pending != nil || f.Generation != physical {
			return invalid()
		}
	case "prepared":
		if f.Pending == nil || !check(*f.Pending) || f.Generation != physical+1 || f.Pending.Predecessor != dirJSONHash(f.Graph) {
			return invalid()
		}
		checked, e := dirBindSnapshot(f.Graph)
		if e != nil {
			return e
		}
		if _, e := dirMove(checked, f.Pending.Request); e != nil {
			return e
		}
	default:
		return invalid()
	}
	if f.Graph.Version != version {
		return invalid()
	}
	base := f.Graph
	// Validate a stored history by rewinding detached metadata through exact
	// predecessors. Nothing is written and no approved action is re-issued.
	for i := len(f.History) - 1; i >= 0; i-- {
		current := base
		base, e = dirRewind(current, f.History[i])
		if e != nil {
			return e
		}
	}
	if base.Scope != sc || base.Version != legacy.CatalogVersion {
		return invalid()
	}
	files := 0
	for _, r := range legacy.Records {
		if r.Owner != sc.Owner || r.Epoch != sc.Epoch {
			continue
		}
		files++
		v, ok := base.Files[dirFileID(r.Item.ID)]
		if !ok || v.Blob != string(r.Blob) || v.Name != r.Item.Name || v.Hash != r.Item.SHA256 ||
			int64(v.Bytes) != r.Item.Bytes || v.Revision != r.Item.Revision || v.Trashed != r.Item.Trashed {
			return invalid()
		}
	}
	stages := 0
	for _, row := range legacy.Stages {
		if row.Owner != sc.Owner || row.Epoch != sc.Epoch {
			continue
		}
		stages++
		name, ok := base.Stages[dirStageID(row.Stage.ID)]
		if !ok || name != row.Stage.Name {
			return invalid()
		}
	}
	if files != len(base.Files) || stages != len(base.Stages) {
		return invalid()
	}

	return nil
}

func dirRewind(current dirGraph, d dirEdge) (dirGraph, error) {
	from, to, target := d.Request.From, d.Request.To, d.Request.Folder
	if from == to || from == target || to == target || current.Version != d.ResultVersion {
		return dirGraph{}, invalid()
	}
	prior := current
	prior.Nodes = make(map[dirNodeID]dirNode, len(current.Nodes))
	for id, n := range current.Nodes {
		prior.Nodes[id] = n
	}
	prior.Version = d.Request.Version
	for id, rev := range map[dirNodeID]uint64{from: d.Request.FromRev, to: d.Request.ToRev, target: d.Request.FolderRev} {
		n, ok := prior.Nodes[id]
		if !ok || rev >= MaxSafeInteger || n.Rev != rev+1 {
			return dirGraph{}, invalid()
		}
		n.Rev = rev
		if id == target {
			if n.Parent != to {
				return dirGraph{}, invalid()
			}
			n.Parent = from
		}
		prior.Nodes[id] = n
	}
	if dirJSONHash(prior) != d.Predecessor {
		return dirGraph{}, invalid()
	}
	checked, e := dirBindSnapshot(prior)
	if e != nil {
		return dirGraph{}, e
	}
	recalculated, e := dirMove(checked, d.Request)
	if e != nil || !reflect.DeepEqual(recalculated, current) {
		return dirGraph{}, invalid()
	}
	return prior, nil
}
