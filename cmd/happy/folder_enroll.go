package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"

	"happy.local/happy/internal/core"
)

const folderEnrollCommand = "folders-enroll"

func runFolderEnroll(ctx context.Context, argv []string, output io.Writer) error {
	f := flag.NewFlagSet(folderEnrollCommand, flag.ContinueOnError)
	f.SetOutput(io.Discard)
	var data, input localAIPathFlag
	f.Var(&data, "data", "existing absolute private state directory")
	f.Var(&input, "owner-input", "private owner credential JSON path")
	if f.Parse(argv) != nil || f.NArg() != 0 || data.count != 1 || input.count != 1 ||
		!filepath.IsAbs(data.value) || !filepath.IsAbs(input.value) || ctx.Err() != nil {
		return errors.New("folders_enrollment_usage")
	}
	terminal, err := openLocalTerminal()
	if err != nil {
		return errors.New("local_terminal_required")
	}
	defer terminal.Close()
	info, err := terminal.Stat()
	if err != nil || info.Mode()&os.ModeCharDevice == 0 {
		return errors.New("local_terminal_required")
	}
	c, err := core.OpenLocalIdentity(filepath.Join(data.value, "state.json"), nil)
	if err != nil {
		return err
	}
	defer c.Close()
	enc := json.NewEncoder(output)
	err = c.EnrollOwnedFolders(ctx, input.value, func(plan core.LocalFolderEnrollmentPlan) bool {
		review := struct {
			Plan   core.LocalFolderEnrollmentPlan `json:"plan"`
			Notice string                         `json:"notice"`
		}{plan, "Create a new empty, separate folder library. Existing files will not be migrated or changed."}
		if enc.Encode(review) != nil {
			return false
		}
		if _, err := fmt.Fprintln(terminal, "Confirm the new folder library by typing this exact plan ID:", plan.ID); err != nil {
			return false
		}
		return readLocalTerminalID(ctx, terminal, plan.ID, plan.Expires)
	})
	if err != nil {
		return err
	}
	if enc.Encode(map[string]string{"status": "enrolled"}) != nil {
		return errors.New("folders_enrollment_result_unavailable")
	}
	return nil
}
