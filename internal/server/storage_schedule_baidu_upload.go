package server

import (
	"context"
	"crypto/sha256"
	"encoding/hex"

	"happy.local/happy/internal/cloudstorage"
	"happy.local/happy/internal/core"
)

func (s *Server) runBaiduScheduledUploadRound(ctx context.Context, j *storageScheduleJob) (out storageScheduleStatus, err error) {
	bound, ok := j.source.(*cloudstorage.BaiduScheduledSource)
	current := func() bool { return ctx.Err() == nil && bound.Active() && s.storageScheduleAuthority(j.owner) }
	if !ok || !current() {
		return out, cloudstorage.ErrScope
	}
	if !j.baiduPairMedia.observed {
		return out, errBaiduPairMedia
	}
	// A new round must never adopt a different volume at the same path.
	media := j.baiduPairMedia
	proof, files, err := s.gateway.SnapshotBaiduScheduledUploadSource(ctx, j.owner, j.target.Parent, media.observeBaidu)
	if err != nil {
		return out, err
	}
	defer func() {
		for _, f := range files {
			clear(f.Data)
		}
	}()
	if proof.Name() != j.localName || proof.Parent() != j.localParent {
		return out, cloudstorage.ErrInvalid
	}
	if len(files) == 0 {
		return out, nil
	}
	input := make([]cloudstorage.BaiduCompareFile, 0, len(files))
	for _, f := range files {
		input = append(input, cloudstorage.BaiduCompareFile{Name: f.Name, Data: f.Data})
	}
	var mediaErr error
	origin := func(call context.Context, remote, account string, file cloudstorage.BaiduFileDigest) ([32]byte, error) {
		folder, item, ok := proof.BaiduTimedUploadFile(file.Name, file.SHA256, file.Size)
		if !ok || !current() {
			return [32]byte{}, cloudstorage.ErrScope
		}
		return s.gateway.BaiduTimedUploadOrigin(call, j.owner, folder, item, remote, account, "", &j.baiduReceiptLibrary)
	}
	result, err := bound.UploadMissingWithHistory(ctx, input, func() bool { return s.storageScheduleAuthority(j.owner) }, func(call context.Context) error {
		if !current() {
			return cloudstorage.ErrScope
		}
		return s.gateway.VerifyBaiduScheduledUploadSource(call, j.owner, proof, func(scope core.MountedFolderMediaReviewScope, library core.BaiduScheduleLibrary, refusal error) error {
			mediaErr = media.observeBaidu(scope, library, refusal)
			return mediaErr
		})
	}, origin)
	// UploadMissing suppresses a failed local check as ErrScope only
	// before a write. Never replace a possibly committed write's error.
	if err == cloudstorage.ErrScope && mediaErr != nil {
		err = mediaErr
	}
	// Copied is the existing one-round field. Uploaded supplies the shared
	// cumulative upload counter. A pending file is never part of Added.
	out.Copied, out.Uploaded, out.Kept = result.Added, result.Added, result.Kept
	// Capture only the reviewed local snapshot before its bytes are cleared.
	// This is not a provider receipt or permission to resume the timer.
	if result.CheckName != "" {
		for _, f := range files {
			if f.Name == result.CheckName {
				sum := sha256.Sum256(f.Data)
				out.CheckUploadName = f.Name
				out.baiduPairProof = cloudstorage.BaiduFileDigest{Name: f.Name, Size: len(f.Data), SHA256: hex.EncodeToString(sum[:])}
				break
			}
		}
	}
	return out, err
}
