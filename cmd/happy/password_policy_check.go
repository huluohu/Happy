package main

import (
	"encoding/json"
	"errors"
	"happy.local/happy/internal/core"
	"io"
	"strings"
)

func runPasswordPolicyCheck(args []string, out io.Writer) error {
	unavailable := errors.New("password_policy_unavailable")
	if len(args) != 2 || args[0] != "--file" || args[1] == "" || strings.HasPrefix(args[1], "-") {
		return unavailable
	}
	policy, err := core.LoadAccountPolicy(args[1])
	if err != nil {
		return unavailable
	}
	result := struct {
		Status     string `json:"status"`
		EntryCount int    `json:"entryCount"`
	}{Status: "valid", EntryCount: policy.EntryCount()}
	if json.NewEncoder(out).Encode(result) != nil {
		return unavailable
	}
	return nil
}
