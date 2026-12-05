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
	if len(args) != 3 && len(args) != 5 || ctx == nil || stdout == nil {
		return errSTUNDiagnoseUsage
	}
	values := make(map[string]string, len(args))
	for _, arg := range args {
		key, val, ok := strings.Cut(arg, "=")
		if !ok || val == "" || values[key] != "" {
			return errSTUNDiagnoseUsage
		}
		switch key {
		case "--scope", "--transport", "--server", "--count", "--interval":
			values[key] = val
		default:
			return errSTUNDiagnoseUsage
		}
	}
	if len(args) == 5 {
		countText, intervalText := values["--count"], values["--interval"]
		count, cErr := strconv.Atoi(countText)
		seconds, sErr := strconv.Atoi(strings.TrimSuffix(intervalText, "s"))
		if values["--transport"] != "udp" || cErr != nil || sErr != nil ||
			countText != strconv.Itoa(count) || intervalText != strconv.Itoa(seconds)+"s" ||
			count < 2 || count > 6 || seconds < 2 || seconds > 30 {
			return errSTUNDiagnoseUsage
		}
		out, err := stunwire.MonitorUDP(ctx, values["--scope"], values["--server"], count, time.Duration(seconds)*time.Second)
		if err != nil {
			return err
		}
		return json.NewEncoder(stdout).Encode(struct {
			Scope           string `json:"scope"`
			Transport       string `json:"transport"`
			IntervalSeconds int    `json:"intervalSeconds"`
			stunwire.UDPMonitorResult
		}{values["--scope"], "udp", seconds, out})
	}
	if values["--count"] != "" || values["--interval"] != "" {
		return errSTUNDiagnoseUsage
	}
	result, err := stunwire.Diagnose(ctx, values["--scope"], values["--transport"], values["--server"])
	if err != nil {
		return err
	}
	return encodeSTUNObservation(stdout, values["--scope"], values["--transport"], result)
}

func runSTUNTCPLocal(ctx context.Context, args []string, stdout io.Writer) error {
	if len(args) != 1 {
		return errors.New("stun_tcp_local_usage")
	}
	result, err := stunwire.ProbeTCP(ctx, args[0], 2*time.Second)
	if err != nil {
		return err
	}
	return encodeSTUNObservation(stdout, "loopback-only", "tcp", result)
}

func encodeSTUNObservation(stdout io.Writer, scope, transport string, result stunwire.Observation) error {
	return json.NewEncoder(stdout).Encode(struct {
		Scope       string `json:"scope"`
		Transport   string `json:"transport"`
		Mapped      string `json:"mapped"`
		Attempts    int    `json:"attempts"`
		ElapsedMS   int64  `json:"elapsedMs"`
		Fingerprint bool   `json:"fingerprint"`
	}{scope, transport, result.Mapped.String(), result.Attempts, result.ElapsedMS, result.Fingerprint})
}
