package core

import (
	"context"
	"errors"

	"happy.local/happy/internal/rclonemanager"
)

// RcloneResult returns only the original owner's exact verified destination
// bytes. It never serves the original private source as a fallback.
func (g *Gateway) RcloneResult(ctx context.Context, p Principal, id string) ([]byte, string, error) {
	if !validWOLHex(id, 48) {
		return nil, "", fail("rclone_invalid")
	}
	g.mu.Lock()
	j, e := g.rcloneJobLocked(p, id)
	controller := g.rclone
	if e != nil || controller == nil || j.Status != "succeeded" || !j.Rclone.ResultVerified {
		g.mu.Unlock()
		if e != nil {
			return nil, "", e
		}
		return nil, "", fail("rclone_result_unavailable")
	}
	g.rcloneWorkers.Add(1)
	g.mu.Unlock()
	defer g.rcloneWorkers.Done()
	r := j.Rclone
	b, e := controller.manager.ReadCopyResult(ctx, r.ComponentJobID, r.ComponentPlanID,
		r.ComponentDigest, r.DestinationID, r.Source.Name, r.Source.Bytes, r.Source.SHA256)
	if errors.Is(e, rclonemanager.ErrBusy) {
		return nil, "", fail("rclone_busy")
	}
	if e != nil {
		return nil, "", fail("rclone_result_unavailable")
	}
	g.mu.Lock()
	_, e = g.rcloneJobLocked(p, id)
	same := controller == g.rclone
	g.mu.Unlock()
	if e != nil || !same || ctx.Err() != nil {
		clear(b)
		return nil, "", fail("rclone_forbidden")
	}
	return b, r.Source.Name, nil
}
