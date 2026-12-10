package main

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"strconv"
	"strings"
	"time"

	"happy.local/happy/internal/stunwire"
)

const stunTCPLocalCommand = "stun-tcp-local"
const stunDiagnoseCommand = "stun-diagnose"

var errSTUNDiagnoseUsage = errors.New("stun_diagnose_usage")

func runSTUNDiagnose(ctx context.Context, args []string, stdout io.Writer) error {
	if len(args) < 3 || len(args) > 7 || ctx == nil || stdout == nil {
		return errSTUNDiagnoseUsage
	}
	values := make(map[string]string, len(args))
	showLocal := false
	for _, arg := range args {
		if arg == "--show-local" {
			if showLocal {
				return errSTUNDiagnoseUsage
			}
			showLocal = true
			continue
		}
		key, val, ok := strings.Cut(arg, "=")
		if !ok || val == "" || values[key] != "" {
			return errSTUNDiagnoseUsage
		}
		switch key {
		case "--scope", "--transport", "--server", "--count", "--interval", "--source":
			values[key] = val
		default:
			return errSTUNDiagnoseUsage
		}
	}
	if values["--scope"] == "" || values["--transport"] == "" || values["--server"] == "" {
		return errSTUNDiagnoseUsage
	}
	showLocal = showLocal || values["--source"] != ""
	if values["--count"] != "" || values["--interval"] != "" {
		countText, intervalText := values["--count"], values["--interval"]
		count, cErr := strconv.Atoi(countText)
		seconds, sErr := strconv.Atoi(strings.TrimSuffix(intervalText, "s"))
		if values["--transport"] != "udp" || cErr != nil || sErr != nil ||
			countText != strconv.Itoa(count) || intervalText != strconv.Itoa(seconds)+"s" ||
			count < 2 || count > 6 || seconds < 2 || seconds > 30 {
			return errSTUNDiagnoseUsage
		}
		out, err := stunwire.MonitorUDPFrom(ctx, values["--scope"], values["--server"], values["--source"], count, time.Duration(seconds)*time.Second)
		if err != nil {
			return err
		}
		if !showLocal {
			out.Local = ""
		}
		return json.NewEncoder(stdout).Encode(struct {
			Scope           string `json:"scope"`
			Transport       string `json:"transport"`
			IntervalSeconds int    `json:"intervalSeconds"`
			stunwire.UDPMonitorResult
		}{values["--scope"], "udp", seconds, out})
	}
	result, err := stunwire.DiagnoseFrom(ctx, values["--scope"], values["--transport"], values["--server"], values["--source"])
	if err != nil {
		return err
	}
	return encodeSTUNObservation(stdout, values["--scope"], values["--transport"], result, showLocal)
}

func runSTUNTCPLocal(ctx context.Context, args []string, stdout io.Writer) error {
	if len(args) != 1 {
		return errors.New("stun_tcp_local_usage")
	}
	result, err := stunwire.ProbeTCP(ctx, args[0], 2*time.Second)
	if err != nil {
		return err
	}
	return encodeSTUNObservation(stdout, "loopback-only", "tcp", result, false)
}

func encodeSTUNObservation(stdout io.Writer, scope, transport string, result stunwire.Observation, includeLocal bool) error {
	var local string
	if includeLocal {
		local = result.Local.String()
	}
	return json.NewEncoder(stdout).Encode(struct {
		Scope       string `json:"scope"`
		Transport   string `json:"transport"`
		Mapped      string `json:"mapped"`
		Local       string `json:"local,omitempty"`
		Attempts    int    `json:"attempts"`
		ElapsedMS   int64  `json:"elapsedMs"`
		Fingerprint bool   `json:"fingerprint"`
	}{scope, transport, result.Mapped.String(), local, result.Attempts, result.ElapsedMS, result.Fingerprint})
}
