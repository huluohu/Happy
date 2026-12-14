package cloudstorage

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"strconv"
	"strings"
)

// BaiduPairOrigin rechecks the owner's original saved pair, enrollment,
// current file identity and revision. Never supplied by a remote client.
type BaiduPairOrigin func(context.Context, string, string, BaiduFileDigest) ([32]byte, error)

type baiduHistoryFence interface {
	historySlot(string, string, BaiduFileDigest) (string, [32]byte, bool)
	historyRead(string) []byte
	historyCreate(string, []byte) bool
}

type baiduPairHistoryRun struct {
	journal baiduHistoryFence
	origin  BaiduPairOrigin
	event   [32]byte
}

func (s *BaiduScheduledSource) RunSavedBaiduPair(ctx context.Context, in BaiduPairWork, job string, round int, origin BaiduPairOrigin) (BaiduPairView, error) {
	raw, err := hex.DecodeString(job)
	if err != nil || len(raw) != 24 || round < 1 || origin == nil || s.writeAccount == "" ||
		!s.Active() || !s.c.baiduBatchWritable() || s.DirectoryGrantFingerprint() == [32]byte{} {
		return BaiduPairView{}, ErrScope
	}
	journal, ok := s.c.baiduUpload.fence.(baiduHistoryFence)
	if !ok {
		// Only a separately pinned journal supports historical receipts.
		// Unpinned legacy sources retain their original behavior.
		return s.RunPair(ctx, in)
	}
	event := sha256.Sum256([]byte(fmt.Sprintf("happy:pair-event:1:%x:%d:%x", raw, round, s.DirectoryGrantFingerprint())))
	return s.pairWithHistory(ctx, "", in, true, &baiduPairHistoryRun{journal, origin, event})
}

// The v1 reservation remains exclusive and non-authorizing. These separate
// append-only records apply only to the original, intact operator journal.
// Checksums bind records together, not signatures or rollback protection.
func baiduHistoryIntent(slot, origin, event [32]byte) []byte {
	sum := sha256.Sum256([]byte(fmt.Sprintf("happy:pair-intent:1:%x:%x:%x", slot, origin, event)))
	return []byte(fmt.Sprintf("BP1 %x %x\n", event, sum))
}

func baiduHistoryStored(intent []byte, id string) []byte {
	n, err := strconv.ParseUint(id, 10, 64)
	if err != nil || n == 0 || strconv.FormatUint(n, 10) != id {
		return nil
	}
	sum := sha256.Sum256([]byte("happy:pair-stored:1:" + string(intent) + id))
	return []byte(fmt.Sprintf("BS1 %s %x\n", id, sum))
}

func baiduHistoryReady(result []byte) []byte {
	return []byte(fmt.Sprintf("BR1 %x\n", sha256.Sum256(result)))
}

func baiduHistoryLookup(j baiduHistoryFence, key string, slot, origin [32]byte) string {
	intent := j.historyRead(key + ".pair-intent")
	parts := strings.Fields(string(intent))
	if len(parts) != 3 {
		return ""
	}
	event, err := hex.DecodeString(parts[1])
	if err != nil || len(event) != 32 || !bytes.Equal(intent, baiduHistoryIntent(slot, origin, [32]byte(event))) {
		return ""
	}
	result := j.historyRead(key + ".pair-stored")
	fields := strings.Fields(string(result))
	if len(fields) != 3 || !bytes.Equal(result, baiduHistoryStored(intent, fields[1])) {
		return ""
	}
	// The marker is created only AFTER syncing the complete settlement and
	// its directory. A missing marker (including a crash) is indeterminate.
	if !bytes.Equal(j.historyRead(key+".pair-ready"), baiduHistoryReady(result)) {
		return ""
	}
	return fields[1]
}

// BaiduPairHistory never lists or downloads a namesake. Fresh consent is
// only for checking the original app/account/folder. No job is resumed.
func (c *BrowserConnection) BaiduPairHistory(ctx context.Context, owner, grant string, file BaiduFileDigest, origin BaiduPairOrigin, live func() bool) (string, error) {
	if len(grant) != 43 || origin == nil || !validBaiduUpload(file.Name, file.SHA256, file.Size) ||
		live == nil || !live() || !c.baiduBatchWritable() {
		return "", ErrScope
	}
	journal, ok := c.baiduUpload.fence.(baiduHistoryFence)
	if !ok {
		return "", ErrScope
	}
	var id string
	err := c.runForBaiduGrant(ctx, owner, grant, func(call context.Context, r BinaryReader) error {
		reader, ok := r.(*BaiduApprovedCatalog)
		if !ok || c.baiduDirectoryApp != c.baiduUpload.app {
			return ErrScope
		}
		for i := 0; i < 2; i++ {
			if call.Err() != nil || !live() || !c.baiduBatchWritable() {
				return ErrScope
			}
			account, err := reader.baiduAccountBinding(call, c.baiduDirectoryApp)
			if err != nil {
				return err
			}
			source, err := origin(call, reader.folder, account, file)
			if err != nil || source == [32]byte{} {
				return ErrScope
			}
			key, slot, ok := journal.historySlot(c.baiduUpload.app, reader.folder, file)
			if !ok {
				return ErrIncomplete
			}
			found := baiduHistoryLookup(journal, key, slot, source)
			if found == "" || i != 0 && found != id {
				return ErrIncomplete
			}
			id = found
		}
		return call.Err()
	})
	if err != nil || id == "" || ctx.Err() != nil || !live() || !c.baiduBatchWritable() {
		return "", ErrIncomplete
	}
	return id, nil
}
