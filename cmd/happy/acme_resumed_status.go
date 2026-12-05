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

const acmeResumedStatusCommand = "acme-resumed-order-status"

var errACMEResumedStatusUsage = errors.New("acme_resumed_status_usage")

func runACMEResumedStatus(parent context.Context, args []string, out io.Writer) error {
	var path string
	switch {
	case len(args) == 2 && args[0] == "--policy":
		path = args[1]
	case len(args) == 1 && strings.HasPrefix(args[0], "--policy="):
		path = strings.TrimPrefix(args[0], "--policy=")
	}
	if path == "" || parent == nil || out == nil {
		return errACMEResumedStatusUsage
	}
	ctx, cancel := context.WithTimeout(parent, 18*time.Second)
	defer cancel()
	result, err := core.InspectNativeACMEResumedOrderStatus(ctx, path)
	if err != nil {
		return err
	}
	if err = json.NewEncoder(out).Encode(struct {
		Status            string `json:"status"`
		OriginalUnknown   bool   `json:"originalUnknown"`
		RetryAfterSeconds uint32 `json:"retryAfterSeconds,omitempty"`
	}{result.Status, result.OriginalUnknown, result.RetryAfterSeconds}); err != nil {
		return errors.New("acme_resumed_status_output")
	}
	return nil
}
