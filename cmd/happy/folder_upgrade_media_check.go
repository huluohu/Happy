package main

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"path/filepath"
	"regexp"
	"time"

	"happy.local/happy/internal/core"
)

const upgradeEnrolledMediaCheckCommand = "folders-upgrade-media-check"

var errUpgradeEnrolledMediaCheckUsage = errors.New("folders_upgrade_media_check_expected_directory")

func runUpgradeEnrolledMediaCheck(args []string, out io.Writer) error {
	sha := regexp.MustCompile("^[a-f0-9]{64}$")
	if (len(args) != 4 && len(args) != 6) || args[0] != "--data" || args[2] != "--registration-sha256" ||
		!sha.MatchString(args[3]) || !filepath.IsAbs(args[1]) ||
		filepath.Clean(args[1]) != args[1] || args[1] == "/" || out == nil {
		return errUpgradeEnrolledMediaCheckUsage
	}
	status, receipt := "media_unverified", ""
	if len(args) == 6 {
		if args[4] != "--catalog-sha256" || !sha.MatchString(args[5]) {
			return errUpgradeEnrolledMediaCheckUsage
		}
		index, err := hex.DecodeString(args[5])
		if err != nil {
			return errUpgradeEnrolledMediaCheckUsage
		}
		ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
		defer cancel()
		receipt = core.InspectNativeColdMountedMedia(ctx, args[1], args[3], [32]byte(index))
		if receipt == "" {
			return errors.New("folders_cold_media_unverified")
		}
		status = "cold_media_verified"
	} else if receipt = core.InspectNativeUpgradeEnrolledMedia(args[1], args[3]); receipt != "" {
		status = "verified"
	}
	return json.NewEncoder(out).Encode(struct {
		Status  string `json:"status"`
		Receipt string `json:"receipt,omitempty"`
	}{status, receipt})
}
