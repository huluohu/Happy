package main

import (
	"encoding/json"
	"errors"
	"io"
	"path/filepath"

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
