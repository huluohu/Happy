package main

import (
	"encoding/json"
	"errors"
	"io"
	"path/filepath"
	"regexp"

	"happy.local/happy/internal/core"
)

const upgradeEnrolledMediaCheckCommand = "folders-upgrade-media-check"

var errUpgradeEnrolledMediaCheckUsage = errors.New("folders_upgrade_media_check_expected_directory")

func runUpgradeEnrolledMediaCheck(args []string, out io.Writer) error {
	if len(args) != 4 || args[0] != "--data" || args[2] != "--registration-sha256" ||
		!regexp.MustCompile("^[a-f0-9]{64}$").MatchString(args[3]) || !filepath.IsAbs(args[1]) ||
		filepath.Clean(args[1]) != args[1] || args[1] == "/" || out == nil {
		return errUpgradeEnrolledMediaCheckUsage
	}
	status := "media_unverified"
	receipt := core.InspectNativeUpgradeEnrolledMedia(args[1], args[3])
	if receipt != "" {
		status = "verified"
	}
	return json.NewEncoder(out).Encode(struct {
		Status  string `json:"status"`
		Receipt string `json:"receipt,omitempty"`
	}{status, receipt})
}
