// Disabled directory metadata proof. No runtime storage or authority consumer.
package filebrowser

import (
	"errors"
	"maps"
	"strings"
)

const (
	dirRoot      = "root"
	dirMaxNodes  = 64
	dirMaxLeaves = 64
	dirMaxDepth  = 8
)

type dirNode struct {
	Parent dirNodeID
	Name   string
	Rev    uint64
}

type dirNodeID string
type dirFileID string
type dirStageID string
type dirScope struct{ Owner, Epoch, Store string }

type dirLeaf struct {
	Parent           dirNodeID
	Blob, Name, Hash string
	Bytes            int
	Revision         uint64
	Trashed          bool
}

type dirGraph struct {
	Scope   dirScope
	Version uint64
	Nodes   map[dirNodeID]dirNode
	Files   map[dirFileID]dirLeaf
	Stages  map[dirStageID]string
}

type dirMoveRequest struct {
	Scope                     dirScope
	Version                   uint64
	Generation                uint64
	From, To, Folder          dirNodeID
	FromRev, ToRev, FolderRev uint64
}

// An authority-free synthetic boundary: future production would create
// this from an authoritative scope and catalog under its existing lock.
// Caller-supplied request maps never enter the reducer.
type dirSnapshot struct {
	value dirGraph
	valid bool
}

func dirBindSnapshot(authoritative dirGraph) (dirSnapshot, error) {
	if err := dirValidate(authoritative); err != nil {
		return dirSnapshot{}, err
	}
	return dirSnapshot{dirGraph{Scope: authoritative.Scope, Version: authoritative.Version,
		Nodes: maps.Clone(authoritative.Nodes), Files: maps.Clone(authoritative.Files), Stages: maps.Clone(authoritative.Stages)}, true}, nil
}

func dirMove(approved dirSnapshot, req dirMoveRequest) (dirGraph, error) {
	if !approved.valid {
		return dirGraph{}, errors.New("invalid_graph")
	}
	input := approved.value
	source, srcOK := input.Nodes[req.From]
	destination, destOK := input.Nodes[req.To]
	folder, folderOK := input.Nodes[req.Folder]
	if req.Scope != input.Scope || req.Folder == dirRoot || req.From == req.To ||
		!srcOK || !destOK || !folderOK || folder.Parent != req.From {
		return dirGraph{}, errors.New("invalid_move")
	}
	if input.Version != req.Version || source.Rev != req.FromRev || destination.Rev != req.ToRev || folder.Rev != req.FolderRev {
		return dirGraph{}, errors.New("stale_revision")
	}
	for ancestor := req.To; ancestor != ""; ancestor = input.Nodes[ancestor].Parent {
		if ancestor == req.Folder {
			return dirGraph{}, errors.New("descendant")
		}
	}
	for _, sibling := range input.Nodes {
		if sibling.Parent == req.To && NameKey(sibling.Name) == NameKey(folder.Name) {
			return dirGraph{}, errors.New("sibling_collision")
		}
	}
	for _, file := range input.Files {
		if file.Parent == req.To && NameKey(file.Name) == NameKey(folder.Name) {
			return dirGraph{}, errors.New("sibling_collision")
		}
	}
	if req.To == dirRoot {
		for _, reserved := range input.Stages {
			if NameKey(reserved) == NameKey(folder.Name) {
				return dirGraph{}, errors.New("sibling_collision")
			}
		}
	}
	if input.Version >= MaxSafeInteger || source.Rev >= MaxSafeInteger || destination.Rev >= MaxSafeInteger || folder.Rev >= MaxSafeInteger {
		return dirGraph{}, errors.New("revision_limit")
	}
	draft := dirGraph{Scope: input.Scope, Version: input.Version + 1, Nodes: maps.Clone(input.Nodes), Files: maps.Clone(input.Files), Stages: maps.Clone(input.Stages)}
	source.Rev++
	destination.Rev++
	folder.Rev++
	folder.Parent = req.To
	draft.Nodes[req.From] = source
	draft.Nodes[req.To] = destination
	draft.Nodes[req.Folder] = folder
	if err := dirValidate(draft); err != nil {
		return dirGraph{}, err
	}
	return draft, nil
}

func dirValidate(g dirGraph) error {
	parent, hasRoot := g.Nodes[dirRoot]
	if !validIdentityReference(g.Scope.Owner) || !validIdentityReference(g.Scope.Epoch) || !validID(g.Scope.Store, "fs-") || g.Version > MaxSafeInteger || !hasRoot || parent.Parent != "" || parent.Name != dirRoot ||
		len(g.Nodes) > dirMaxNodes || g.Files == nil || len(g.Files) > dirMaxLeaves || len(g.Stages) > MaxStages || len(g.Files)+len(g.Stages) > dirMaxLeaves {
		return errors.New("invalid_graph")
	}
	type siblingKey struct {
		parent dirNodeID
		folded string
	}
	siblings := make(map[siblingKey]bool, len(g.Nodes))
	excessiveDepth := false
	for id, n := range g.Nodes {
		if (id != dirRoot && !validID(string(id), "d-")) || n.Rev == 0 || n.Rev > MaxSafeInteger || ValidateName(n.Name) != nil {
			return errors.New("invalid_graph")
		}
		if id == dirRoot {
			continue
		}
		key := siblingKey{n.Parent, NameKey(n.Name)}
		if n.Parent == "" || siblings[key] {
			return errors.New("invalid_graph")
		}
		siblings[key] = true
		// At most count steps: unrooted/cyclic existing graphs fail uniformly.
		ancestor := id
		for distance := 0; ; distance++ {
			if ancestor == dirRoot {
				excessiveDepth = excessiveDepth || distance > dirMaxDepth
				break
			}
			found, ok := g.Nodes[ancestor]
			if !ok || distance >= len(g.Nodes) {
				return errors.New("invalid_graph")
			}
			ancestor = found.Parent
		}
	}
	flatFiles := map[string]bool{}
	for id, f := range g.Files {
		_, exists := g.Nodes[f.Parent]
		if !validID(string(id), "f-") || !exists || !validID(f.Blob, "b-") || f.Bytes < 0 || int64(f.Bytes) > MaxFileBytes || f.Revision == 0 || f.Revision > MaxSafeInteger || ValidateName(f.Name) != nil || len(f.Hash) != 64 || strings.ContainsFunc(f.Hash, func(c rune) bool { return !strings.ContainsRune("0123456789abcdef", c) }) {
			return errors.New("invalid_graph")
		}
		folded := NameKey(f.Name)
		key := siblingKey{f.Parent, folded}
		if flatFiles[folded] || siblings[key] {
			return errors.New("invalid_graph")
		}
		flatFiles[folded] = true
		siblings[key] = true
	}
	for id, name := range g.Stages {
		if !validID(string(id), "s-") || ValidateName(name) != nil {
			return errors.New("invalid_graph")
		}
		folded := NameKey(name)
		if flatFiles[folded] || siblings[siblingKey{dirRoot, folded}] {
			return errors.New("invalid_graph")
		}
		flatFiles[folded] = true
	}
	if excessiveDepth {
		return errors.New("depth_limit")
	}
	return nil
}
