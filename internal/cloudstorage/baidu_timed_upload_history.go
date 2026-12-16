package cloudstorage

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"fmt"
)

type baiduTimedClosureState uint8

const (
	baiduTimedClosureUnknown baiduTimedClosureState = iota
	baiduTimedClosureAbsent
	baiduTimedClosurePresent
)

type baiduTimedHistoryFence interface {
	baiduHistoryFence
	timedClosureState(string) baiduTimedClosureState
}

// The attempt fence is still the sole authority against repeat submission.
// This companion is bound to the same original pinned journal/inode and
// carries only a digest of the original owner, source and approved account.
func baiduTimedAttemptRecord(slot, origin [32]byte) []byte {
	sum := sha256.Sum256([]byte(fmt.Sprintf("happy:baidu:timed-attempt:v1:%x:%x", slot, origin)))
	return []byte(fmt.Sprintf("BT1 %x\n", sum))
}

func recordBaiduTimedAttempt(j baiduTimedHistoryFence, app, folder string, file BaiduFileDigest, origin [32]byte) bool {
	key, slot, ok := j.historySlot(app, folder, file)
	return ok && origin != ([32]byte{}) && j.historyCreate(key+".timed-attempt", baiduTimedAttemptRecord(slot, origin))
}

func baiduTimedSettledRecord(original []byte) []byte {
	return []byte(fmt.Sprintf("BTD1 %x\n", sha256.Sum256(original)))
}

// A verified ordinary receipt retires this unknown-outcome action, without
// deleting either prior record or making another remote request.
func settleBaiduTimedAttempt(j baiduTimedHistoryFence, app, folder string, file BaiduFileDigest, origin [32]byte) bool {
	key, slot, ok := j.historySlot(app, folder, file)
	original := baiduTimedAttemptRecord(slot, origin)
	return ok && origin != ([32]byte{}) && subtle.ConstantTimeCompare(j.historyRead(key+".timed-attempt"), original) == 1 &&
		j.historyCreate(key+".timed-settled", baiduTimedSettledRecord(original))
}

func baiduTimedAttemptOpen(j baiduTimedHistoryFence, app, folder string, file BaiduFileDigest, origin [32]byte) bool {
	key, slot, ok := j.historySlot(app, folder, file)
	return ok && origin != ([32]byte{}) && j.timedClosureState(key+".timed-settled") == baiduTimedClosureAbsent &&
		subtle.ConstantTimeCompare(j.historyRead(key+".timed-attempt"), baiduTimedAttemptRecord(slot, origin)) == 1 &&
		j.timedClosureState(key+".timed-settled") == baiduTimedClosureAbsent
}

// VerifyBaiduTimedAttempt asks about currently visible bytes, never which
// operation created them. No original record means no remote file read.
func (c *BrowserConnection) VerifyBaiduTimedAttempt(ctx context.Context, owner, grant string, file BaiduFileDigest, origin BaiduPairOrigin, live func() bool) (string, error) {
	if origin == nil || live == nil || !live() || !c.baiduBatchWritable() || c.baiduDirectoryApp != c.baiduUpload.app {
		return "", ErrBaiduRecoveryAccount
	}
	j, ok := c.baiduUpload.fence.(baiduTimedHistoryFence)
	if !ok {
		return "", ErrBaiduRecoveryAccount
	}
	pinned := func(folder, account string) bool {
		if ctx.Err() != nil || !live() || !c.baiduBatchWritable() {
			return false
		}
		got, e := origin(ctx, folder, account, file)
		return e == nil && baiduTimedAttemptOpen(j, c.baiduUpload.app, folder, file, got)
	}
	out, err := c.VerifyBaiduFiles(ctx, owner, grant, []BaiduFileDigest{file}, live, pinned)
	if err != nil {
		return "", err
	}
	if len(out) != 1 || !live() {
		return "", ErrBaiduRecoveryGrant
	}
	return out[0], nil
}
