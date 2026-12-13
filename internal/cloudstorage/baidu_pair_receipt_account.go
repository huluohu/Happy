package cloudstorage

import (
	"crypto/sha256"
	"encoding/hex"
	"strings"
)

// BaiduPairReceiptAccount retains only a comparison hash after the worker
// releases its source. It cannot grant directory access or resume a schedule.
type BaiduPairReceiptAccount struct{ digest [sha256.Size]byte }

// NewBaiduPairReceiptAccount binds a job to the provider-derived account key
// verified at admission, not a caller-supplied account or a later login.
func NewBaiduPairReceiptAccount(revision, binding string) (BaiduPairReceiptAccount, error) {
	valid := func(s string, n int) bool {
		if len(s) != n || strings.ToLower(s) != s {
			return false
		}
		_, err := hex.DecodeString(s)
		return err == nil
	}
	if !valid(revision, 48) || !valid(binding, 2*sha256.Size) {
		return BaiduPairReceiptAccount{}, ErrBaiduRecoveryAccount
	}
	sum := sha256.Sum256([]byte("happy:baidu:pair-receipt-account:v1\x00" + revision + "\x00" + binding))
	return BaiduPairReceiptAccount{digest: sum}, nil
}

// Verifier adds the original job constraint to any current saved-pair check.
// VerifyBaiduFiles calls it before listing and again after reading the bytes.
func (a BaiduPairReceiptAccount) Verifier(revision, folder string, saved func(string, string) bool) (func(string, string) bool, error) {
	if a == (BaiduPairReceiptAccount{}) || folder == "" || len(revision) != 48 {
		return nil, ErrBaiduRecoveryAccount
	}
	return func(remote, key string) bool {
		got, err := NewBaiduPairReceiptAccount(revision, key)
		return err == nil && remote == folder && a == got && (saved == nil || saved(remote, key))
	}, nil
}
