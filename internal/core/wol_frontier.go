package core

import (
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"sort"
	"strings"
)

func wolFrontier(jobs []Job, mac string) (WOLFrontier, error) {
	var f WOLFrontier
	decoded, e := hex.DecodeString(strings.ReplaceAll(mac, ":", ""))
	if e != nil || len(decoded) != 6 {
		return f, fail("wol_receipt_invalid")
	}
	ordered := []Job{}
	for _, j := range jobs {
		if j.Operation == wolSendOperation && j.WOL != nil && j.WOL.Review.Target.Config.MAC == mac {
			ordered = append(ordered, j)
		}
	}
	sort.Slice(ordered, func(i, j int) bool { return ordered[i].WOL.Ordinal < ordered[j].WOL.Ordinal })
	b := append([]byte("happy.wol.unknown.v1\x00"), decoded...)
	unknown := []Job{}
	seen := map[string]bool{}
	for i, j := range ordered {
		if j.WOL.Ordinal != uint64(i+1) || j.WOL.Ordinal > 10000 || !validWOLHex(j.ID, 48) || seen[j.ID] {
			return f, fail("wol_receipt_invalid")
		}
		seen[j.ID] = true
		f.Ordinal = j.WOL.Ordinal
		if j.Status == "unknown" {
			unknown = append(unknown, j)
		}
	}
	f.UnknownCount = uint64(len(unknown))
	b = binary.BigEndian.AppendUint32(b, uint32(len(unknown)))
	for _, j := range unknown {
		b = binary.BigEndian.AppendUint64(b, j.WOL.Ordinal)
		id, _ := hex.DecodeString(j.ID)
		b = append(b, id...)
		f.LatestUnknownJobID = j.ID
	}
	sum := sha256.Sum256(b)
	f.UnknownDigest = hex.EncodeToString(sum[:])
	return f, nil
}
func (g *Gateway) wolRunningMACLocked(mac string) bool {
	for _, j := range g.state.Jobs {
		if j.Operation == wolSendOperation && j.WOL != nil && j.WOL.Review.Target.Config.MAC == mac && j.Status == "running" {
			return true
		}
	}
	return false
}

// Validate each retained review against the preceding immutable ordinal stream.
// The digest is recomputed only when an unknown is appended, never from time or
// a mutable profile name. This is data validation, not restored approval.
func validateWOLHistory(jobs []Job, mac string) error {
	ordered := []Job{}
	for _, j := range jobs {
		if j.WOL != nil && j.WOL.Review.Target.Config.MAC == mac {
			ordered = append(ordered, j)
		}
	}
	sort.Slice(ordered, func(i, j int) bool { return ordered[i].WOL.Ordinal < ordered[j].WOL.Ordinal })
	frontier, e := wolFrontier(nil, mac)
	if e != nil {
		return e
	}
	decoded, _ := hex.DecodeString(strings.ReplaceAll(mac, ":", ""))
	b := append([]byte("happy.wol.unknown.v1\x00"), decoded...)
	countOffset := len(b)
	b = binary.BigEndian.AppendUint32(b, 0)
	seen := map[string]bool{}
	for _, j := range ordered {
		if j.WOL.Ordinal != frontier.Ordinal+1 || j.WOL.Review.Frontier != frontier || seen[j.ID] {
			return fail("wol_receipt_invalid")
		}
		seen[j.ID] = true
		frontier.Ordinal = j.WOL.Ordinal
		if j.Status == "unknown" {
			frontier.UnknownCount++
			frontier.LatestUnknownJobID = j.ID
			binary.BigEndian.PutUint32(b[countOffset:countOffset+4], uint32(frontier.UnknownCount))
			b = binary.BigEndian.AppendUint64(b, j.WOL.Ordinal)
			id, _ := hex.DecodeString(j.ID)
			b = append(b, id...)
			sum := sha256.Sum256(b)
			frontier.UnknownDigest = hex.EncodeToString(sum[:])
		}
	}
	return nil
}
