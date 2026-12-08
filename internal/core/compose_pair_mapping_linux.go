//go:build linux

package core

import (
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"
	"syscall"
	"time"
)

func openComposeMapping(data, name string, create bool) (composeMappingPin, os.FileInfo, error) {
	refused := func() (composeMappingPin, os.FileInfo, error) {
		return composeMappingPin{}, nil, fail("frontend_acme_mapping_refused")
	}
	if !validComposeMappingName(name) {
		return refused()
	}
	parent, err := openLocalPrivateInputRoot(data)
	if err != nil {
		return refused()
	}
	defer parent.Close()
	if create {
		if err := parent.Mkdir(composeMappingSubdir, 0700); err != nil && !errors.Is(err, os.ErrExist) {
			return refused()
		}
		if syncOwnedDNSDir(parent) != nil {
			return refused()
		}
	}
	base := filepath.Join(data, composeMappingSubdir)
	root, err := openLocalPrivateInputRoot(base)
	if err != nil {
		return refused()
	}
	defer root.Close()
	// Never reuse an unrelated or previously withdrawn directory as a new grant.
	if create && root.Mkdir(name, 0700) != nil {
		return refused()
	}
	target, err := openLocalPrivateInputRoot(filepath.Join(base, name))
	if err != nil {
		return refused()
	}
	defer target.Close()
	info, err := target.Stat(".")
	if err != nil {
		return refused()
	}
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !ok || stat.Ino == 0 || (create && syncOwnedDNSDir(root) != nil) {
		return refused()
	}
	return composeMappingPin{uint64(stat.Dev), uint64(stat.Ino)}, info, nil
}

func (g *Gateway) loadComposePairMappingLocked(n *nativeSharedTLS) {
	row := g.state.FrontendPairRenewal
	if row == nil || row.ComposeMapping == nil || row.ComposeMapping.Enrollment != hex.EncodeToString(n.digest[:]) {
		return
	}
	m := row.ComposeMapping
	data := filepath.Dir(g.path)
	n.sites[n.pairApex].config.Mapping = filepath.Join(data, composeMappingSubdir, m.Name)
	found, info, err := openComposeMapping(data, m.Name, false)
	if err == nil && found == m.Pin {
		n.pairMappingInfo = info
	}
	// A missing/replaced output cannot export, but must not stop site renewal.
}

func (g *Gateway) ManageComposePairMapping(p Principal, in ComposeMappingCommand) (ComposeMappingReply, error) {
	g.mu.Lock()
	defer g.mu.Unlock()
	var out ComposeMappingReply
	if err := g.frontendTLSOwnerLocked(p); err != nil {
		return out, err
	}
	n, c := g.nativeSharedTLS, g.composePair
	current := g.pairRenewalStatusLocked()
	if g.closed || c == nil || c.unknown || n == nil || n.privateIssuer == nil || current == nil ||
		current.Enabled || current.Phase != "paused" || n.control.done != nil || !n.pinnedRules(g) ||
		in.Binding != current.Binding || in.Revision == nil || *in.Revision != current.Revision || *in.Revision >= pairRenewalMaxRevision {
		return out, fail("config_conflict")
	}
	out.Renewal = current
	data := filepath.Dir(g.path)
	if in.Action == "preview" || in.Action == "preview-remove" {
		remove := in.Action == "preview-remove"
		if in.Confirm || in.Review != "" || (remove && (in.Name != "" || current.MappingDirectory == "")) ||
			(!remove && (!validComposeMappingName(in.Name) || current.MappingDirectory != "")) {
			return out, fail("invalid_input")
		}
		path := current.MappingDirectory
		if !remove {
			path = filepath.Join(data, composeMappingSubdir, in.Name)
			if _, err := os.Lstat(path); !errors.Is(err, os.ErrNotExist) {
				return out, fail("frontend_acme_mapping_refused")
			}
		}
		review := ComposeMappingReview{NewID(), path, remove, current.ActiveLeafSHA256, g.now().Add(3 * time.Minute)}
		c.mappingDraft = &composeMappingDraft{review: review, owner: p.authority, binding: current.Binding, name: in.Name, actor: p.Actor, session: p.Session, revision: current.Revision, version: g.state.Version}
		out.Review = &review
		return out, nil
	}
	d := c.mappingDraft
	if in.Name != "" || d == nil || in.Review != d.review.Token || d.owner != p.authority || d.actor != p.Actor || d.session != p.Session || d.binding != current.Binding ||
		d.revision != current.Revision || d.version != g.state.Version || d.review.Leaf != current.ActiveLeafSHA256 || !g.now().Before(d.review.Expires) {
		return out, fail("approval_binding")
	}
	if in.Action == "cancel" && !in.Confirm {
		c.mappingDraft = nil
		return out, nil
	}
	if in.Action != "install" || !in.Confirm {
		return out, fail("confirmation_required")
	}
	c.mappingDraft = nil
	next := g.state
	next.Schema = max(next.Schema, 5)
	row := &frontendPairRenewalDisk{Binding: current.Binding, Revision: current.Revision + 1, HandoffRevoked: n.control.revoked.Load()}
	if prior := g.state.FrontendPairRenewal; prior != nil && prior.Binding == current.Binding {
		row.GrantExtension = prior.GrantExtension
	}
	var info os.FileInfo
	path := ""
	if !d.review.Remove {
		pin, actual, err := openComposeMapping(data, d.name, true)
		if err != nil {
			return out, err
		}
		path, info = d.review.Directory, actual
		row.ComposeMapping = &composeMappingDisk{hex.EncodeToString(n.digest[:]), d.name, pin}
	}
	next.FrontendPairRenewal = row
	if err := g.writer.Save(next); err != nil {
		n.control.uncertain = true
		return out, fail("outcome_unknown")
	}
	g.state.Schema, g.state.FrontendPairRenewal = next.Schema, row
	n.sites[n.pairApex].config.Mapping, n.pairMappingInfo = path, info
	n.control.mapping.Store(pairMappingPending)
	out.Renewal = g.pairRenewalStatusLocked()
	return out, nil
}
