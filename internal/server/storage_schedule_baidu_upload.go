package server

import (
	"context"

	"happy.local/happy/internal/cloudstorage"
)

func (s *Server) runBaiduScheduledUploadRound(ctx context.Context, j *storageScheduleJob) (out storageScheduleStatus, err error) {
	bound, ok := j.source.(*cloudstorage.BaiduScheduledSource)
	current := func() bool { return ctx.Err() == nil && bound.Active() && s.storageScheduleAuthority(j.owner) }
	if !ok || !current() {
		return out, cloudstorage.ErrScope
	}
	proof, files, err := s.gateway.SnapshotBaiduScheduledUploadSource(ctx, j.owner, j.target.Parent)
	if err != nil {
		return out, err
	}
	defer func() {
		for _, f := range files {
			clear(f.Data)
		}
	}()
	if proof.Name() != j.localName {
		return out, cloudstorage.ErrInvalid
	}
	if len(files) == 0 {
		return out, nil
	}
	input := make([]cloudstorage.BaiduCompareFile, 0, len(files))
	for _, f := range files {
		input = append(input, cloudstorage.BaiduCompareFile{Name: f.Name, Data: f.Data})
	}
	result, err := bound.UploadMissing(ctx, input, func() bool { return s.storageScheduleAuthority(j.owner) }, func(call context.Context) error {
		if !current() {
			return cloudstorage.ErrScope
		}
		return s.gateway.VerifyOneDriveFillSource(call, j.owner, proof)
	})
	out.Copied, out.Kept = result.Added, result.Kept
	out.CheckUploadName = result.CheckName
	return out, err
}
