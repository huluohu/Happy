package main

import (
	"context"
	"encoding/json"
	"errors"
	"io"

	"happy.local/happy/internal/core"
)

const acmeDNSIssueCommand = "acme-dns-issue"

var errACMEDNSIssueUsage = errors.New("acme_dns_issue_expected_profile_and_apply")

func runACMEDNSIssue(ctx context.Context, args []string, out io.Writer) error {
	if len(args) != 3 || args[0] != "--profile" || args[1] == "" || args[2] != "--apply" {
		return errACMEDNSIssueUsage
	}
	result, e := core.RunOwnedDNS01(ctx, args[1])
	if e != nil {
		return e
	}
	if out == nil || json.NewEncoder(out).Encode(result) != nil {
		return errors.New("acme_dns_issue_receipt_unavailable")
	}
	return nil
}
