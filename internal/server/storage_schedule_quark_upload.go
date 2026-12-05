package server

import (
	"context"

	"happy.local/happy/internal/cloudstorage"
)

func (s *Server) runQuarkOwnedOutbound(ctx context.Context, j *storageScheduleJob) (out storageScheduleStatus, err error) {
	src, ok := j.source.(*cloudstorage.QuarkOwnedOutbound)
	active := func() bool { return ctx.Err() == nil && src.Active() && s.storageScheduleAuthority(j.owner) }
	if !ok || !active() {
		return out, cloudstorage.ErrScope
	}
	proof, files, e := s.gateway.SnapshotCappedScheduledUploadSource(ctx, j.owner, j.target.Parent)
	if e != nil {
		return out, e
	}
	defer func() {
		for _, f := range files {
			clear(f.Data)
		}
	}()
	if proof.Name() != j.localName || proof.Parent() != j.localParent {
		return out, cloudstorage.ErrScope
	}
	if len(files) == 0 {
		return out, nil
	}
	input := make([]cloudstorage.BaiduCompareFile, 0, len(files))
	for _, f := range files {
		input = append(input, cloudstorage.BaiduCompareFile{Name: f.Name, Data: f.Data})
	}
	out.Rows, err = src.UploadMissing(ctx, input, active, func(call context.Context) error {
		if !active() {
			return cloudstorage.ErrScope
		}
		return s.gateway.VerifyOneDriveFillSource(call, j.owner, proof)
	})
	for _, row := range out.Rows {
		switch row.State {
		case "verified":
			out.Copied++
			out.Uploaded++
		case "kept":
			out.Kept++
		}
	}
	return
}
