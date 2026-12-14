package main

import (
	"encoding/json"
	"errors"
	"happy.local/happy/internal/core"
	"io"
	"os"
	"runtime"
	"runtime/debug"
)

func runRecoveryInspection(directory, candidate string, output io.Writer) error {
	report, e := core.InspectLocalRecovery(directory, candidate)
	if e != nil {
		return e
	}
	if json.NewEncoder(output).Encode(report) != nil {
		return errors.New("recovery_inspection_output_failed")
	}
	return nil
}

// No path, provider credentials or alternate candidate can be supplied.
func runNativeRestartInspection(output io.Writer, https bool) error {
	unavailable := errors.New("native_restart_inspection_unavailable")
	bi, ok := debug.ReadBuildInfo()
	if !ok || runtime.GOOS != "linux" || os.Geteuid() <= 0 || os.Getegid() <= 0 || bi.Path != "happy.local/happy/cmd/happy" {
		return unavailable
	}
	settings := map[string]string{}
	for _, item := range bi.Settings {
		if _, dup := settings[item.Key]; dup {
			return unavailable
		}
		settings[item.Key] = item.Value
	}
	rev := settings["vcs.revision"]
	if settings["vcs"] != "git" || settings["vcs.modified"] != "false" || rev == "" || settings["CGO_ENABLED"] != "0" {
		return unavailable
	}
	profile := "happy-native-restart-v2"
	if https {
		if runManagementTLSCheck([]string{"--data=/var/lib/happy", "--listen=127.0.0.1:16666"}) != nil {
			return unavailable
		}
		profile = "happy-native-restart-https-v2"
	}
	result, err := core.InspectNativeRestart("/var/lib/happy")
	if err != nil {
		return unavailable
	}
	wire := struct {
		Profile      string                       `json:"profile"`
		SourceCommit string                       `json:"sourceCommit"`
		Result       core.NativeRestartInspection `json:"result"`
	}{profile, rev, result}
	if json.NewEncoder(output).Encode(wire) != nil {
		return unavailable
	}
	return nil
}
