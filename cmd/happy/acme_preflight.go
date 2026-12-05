package main

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"strings"
	"time"

	"happy.local/happy/internal/core"
)

const acmeRenewalPreflightCommand = "acme-renewal-preflight"

var errACMERenewalPreflightUsage = errors.New("acme_renewal_preflight_usage")

func runACMERenewalPreflight(parent context.Context, args []string, out io.Writer) error {
	var path string
	live, policySeen := false, false
	for len(args) != 0 {
		arg := args[0]
		args = args[1:]
		switch {
		case arg == "--check-live" && !live:
			live = true
		case arg == "--policy" && !policySeen && len(args) != 0 && !strings.HasPrefix(args[0], "--"):
			path, args, policySeen = args[0], args[1:], true
		case strings.HasPrefix(arg, "--policy=") && !policySeen:
			path, policySeen = strings.TrimPrefix(arg, "--policy="), true
		default:
			return errACMERenewalPreflightUsage
		}
	}
	if path == "" || parent == nil || out == nil {
		return errACMERenewalPreflightUsage
	}
	ctx, cancel := context.WithTimeout(parent, 4*time.Second)
	defer cancel()
	inspect := core.InspectNativeACMERenewalPredecessor
	if live {
		inspect = core.InspectNativeACMERenewalPredecessorLive
	}
	result, err := inspect(ctx, path)
	if err != nil {
		return err
	}
	if json.NewEncoder(out).Encode(result) != nil {
		return errors.New("acme_renewal_preflight_output")
	}
	return nil
}
