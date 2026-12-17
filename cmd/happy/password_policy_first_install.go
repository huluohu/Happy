package main

import (
	"encoding/json"
	"errors"
	"io"
	"strings"

	"happy.local/happy/internal/core"
)

const passwordPolicyFirstCommand = "password-policy-install-first"

func runPasswordPolicyFirstInstall(args []string, out io.Writer) error {
	refusal := errors.New("first_password_policy_unavailable")
	if len(args) != 10 {
		return refusal
	}
	values := map[string]string{}
	for i := 0; i < len(args); i += 2 {
		name, value := args[i], args[i+1]
		switch name {
		case "--file", "--sha256", "--data", "--data-id", "--confirm":
		default:
			return refusal
		}
		if _, duplicate := values[name]; duplicate || value == "" || strings.HasPrefix(value, "-") {
			return refusal
		}
		values[name] = value
	}
	if values["--confirm"] != "import-first-policy-only" {
		return refusal
	}
	pin := values["--sha256"]
	if err := core.InstallFirstAccountPolicy(values["--file"], pin, values["--data"], values["--data-id"]); err != nil {
		return err
	}
	if err := json.NewEncoder(out).Encode(struct {
		Status string `json:"status"`
		SHA256 string `json:"sha256"`
	}{"first-policy-installed", pin}); err != nil {
		return errors.New("first_password_policy_unconfirmed")
	}
	return nil
}
