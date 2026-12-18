package main

import (
	"encoding/json"
	"errors"
	"io"
	"path/filepath"
	"runtime"

	"happy.local/happy/internal/core"
)

const folderInspectCommand = "folders-enrollment-inspect"

var errFolderInspectUsage = errors.New("folders_enrollment_inspect_expected_directory")

func runFolderEnrollmentInspect(args []string, out io.Writer) error {
	if len(args) != 2 || args[0] != "--data" || !filepath.IsAbs(args[1]) || filepath.Clean(args[1]) != args[1] || args[1] == "/" || out == nil {
		return errFolderInspectUsage
	}
	if err := json.NewEncoder(out).Encode(struct {
		Status string `json:"status"`
	}{core.InspectFolderEnrollment(args[1])}); err != nil {
		return errors.New("folders_enrollment_inspect_output_failed")
	}
	return nil
}

const folderEnrollmentRootCheckCommand = "folders-enrollment-root-check"

var errFolderEnrollmentRootCheck = errors.New("folders_enrollment_root_check_refused")

// Use exactly the same private registration comparison as native startup.
// This mode never starts a listener, reads media files or prints a path.
func runFolderEnrollmentRootCheck(args []string) error {
	if runtime.GOOS != "linux" || len(args) != 4 || args[0] != "--data" || args[2] != "--media-root" ||
		args[1] == "/" || args[3] == "/" {
		return errFolderEnrollmentRootCheck
	}
	if core.RequireNativeFolderEnrollmentRoot(args[1], args[3]) != nil {
		return errFolderEnrollmentRootCheck
	}
	return nil
}
