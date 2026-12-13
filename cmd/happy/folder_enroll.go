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
	"strings"

	"happy.local/happy/internal/core"
	fb "happy.local/happy/internal/filebrowser"
)

const folderEnrollCommand = "folders-enroll"

func runFolderEnroll(ctx context.Context, argv []string, output io.Writer) error {
	f := flag.NewFlagSet(folderEnrollCommand, flag.ContinueOnError)
	f.SetOutput(io.Discard)
	var data, input, mediaRoot, mediaProfile, receipt localAIPathFlag
	f.Var(&data, "data", "existing absolute private state directory")
	f.Var(&input, "owner-input", "private owner credential JSON path")
	f.Var(&mediaRoot, "media-root", "optional existing owner-private mounted directory for the new folder library")
	f.Var(&mediaProfile, "media-profile", "explicit opt-in: mounted-media-v1 for a new independent durable folder mount")
	f.Var(&receipt, "registration-receipt", "sha256: include the first mounted-media-v1 registration digest")
	if f.Parse(argv) != nil || f.NArg() != 0 || data.count != 1 || input.count != 1 ||
		!filepath.IsAbs(data.value) || !filepath.IsAbs(input.value) || mediaRoot.count > 1 || mediaProfile.count > 1 ||
		(receipt.count != 0 && (receipt.count != 1 || receipt.value != "sha256" || mediaProfile.count != 1)) ||
		(mediaProfile.count == 1 && (mediaProfile.value != fb.MountedFolderMediaProfile || mediaRoot.count != 1)) ||
		(mediaRoot.count == 1 && !filepath.IsAbs(mediaRoot.value)) || ctx.Err() != nil {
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
	confirm := func(plan core.LocalFolderEnrollmentPlan) bool {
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
	}
	var digest string
	if receipt.count == 1 {
		digest, err = c.EnrollOwnedFoldersWithMountedMediaReceipt(ctx, input.value, mediaRoot.value, confirm)
	} else if mediaProfile.count == 1 {
		err = c.EnrollOwnedFoldersWithMountedMedia(ctx, input.value, mediaRoot.value, confirm)
	} else if mediaRoot.count == 1 {
		err = c.EnrollOwnedFoldersOnMount(ctx, input.value, mediaRoot.value, confirm)
	} else {
		err = c.EnrollOwnedFolders(ctx, input.value, confirm)
	}
	if err != nil {
		return err
	}
	return writeFolderEnrollmentResult(enc, receipt.count == 1, digest)
}

func writeFolderEnrollmentResult(enc *json.Encoder, requested bool, digest string) error {
	result := struct {
		Status       string `json:"status"`
		Registration string `json:"registrationSHA256,omitempty"`
	}{Status: "enrolled"}
	if requested {
		if len(digest) != 64 || strings.Trim(digest, "0123456789abcdef") != "" {
			return errors.New("folders_enrollment_result_unavailable")
		}
		result.Registration = digest
	}
	if enc.Encode(result) != nil {
		return errors.New("folders_enrollment_result_unavailable")
	}
	return nil
}
