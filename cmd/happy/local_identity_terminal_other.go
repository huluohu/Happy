//go:build !darwin && !linux

package main

import (
	"context"
	"errors"
	"happy.local/happy/internal/core"
	"os"
	"time"
)

func openLocalTerminal() (*os.File, error) {
	return nil, errors.New("local_identity_platform_unavailable")
}
func confirmLocalTerminal(context.Context, *os.File, core.LocalIdentityPlan) bool { return false }

func readLocalTerminalID(context.Context, *os.File, string, time.Time) bool { return false }

func readLocalTerminalLine(context.Context, *os.File, time.Time) (string, bool) { return "", false }
