//go:build !linux

package main

import (
	"context"
	"fmt"

	"happy.local/happy/internal/core"
	"happy.local/happy/internal/server"
)

func configureNativeSMBSetup(*server.Server, *core.Gateway, string, string, string, string, string) (func(), error) {
	return nil, fmt.Errorf("smb_setup_unavailable")
}

func prepareNativeSMBSavedStart(string, string, string, string, string) (smbSavedStartup, error) {
	return nil, fmt.Errorf("smb_saved_start_unavailable")
}

func validateSavedSMBNamedPortReservation(string, int, int) error {
	return fmt.Errorf("smb_saved_start_unavailable")
}

func validateSavedSMBOrdinaryPortReservation(string, []int) error {
	return fmt.Errorf("smb_saved_start_unavailable")
}

func configureNativeSMBSavedStart(context.Context, *server.Server, *core.Gateway, smbSavedStartup) (func(), error) {
	return nil, fmt.Errorf("smb_saved_start_unavailable")
}
