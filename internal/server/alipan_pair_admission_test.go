package server

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	fb "happy.local/happy/internal/filebrowser"
)

func TestAlipanScheduleLocalAdmissionNeverReplaysAnAction(t *testing.T) {
	busy := &fb.Error{Code: "files_busy"}
	attempts, entered := 0, 0
	err := pairFolderAdmission(t.Context(), true, func() (bool, error) {
		attempts++
		if attempts < 3 {
			return false, busy
		}
		entered++
		return true, busy
	})
	if err != busy || attempts != 3 || entered != 1 {
		t.Fatal("local admission was not bounded to the point before callback", attempts, entered, err)
	}
	attempts = 0
	err = pairFolderAdmission(t.Context(), false, func() (bool, error) { attempts++; return false, busy })
	if err != busy || attempts != 1 {
		t.Fatal("changed caller without explicit admission wait", attempts, err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Millisecond)
	defer cancel()
	err = pairFolderAdmission(ctx, true, func() (bool, error) { return false, busy })
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatal("admission ignored the original round deadline", err)
	}
	stale := &fb.Error{Code: "files_conflict"}
	attempts = 0
	err = pairFolderAdmission(t.Context(), true, func() (bool, error) { attempts++; return false, stale })
	if err != stale || attempts != 1 || !strings.Contains(stale.Error(), "files_conflict") {
		t.Fatal("retried a changed local snapshot", attempts, err)
	}
}
