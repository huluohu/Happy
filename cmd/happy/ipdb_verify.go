package main

import (
	"encoding/json"
	"errors"
	"io"
	"strings"

	"happy.local/happy/internal/core"
)

const ipdbVerifyCommand = "ipdb-verify"

func runIPDBVerify(args []string, out io.Writer) error {
	if len(args) != 4 || args[0] != "--file" || args[1] == "" ||
		strings.HasPrefix(args[1], "-") || args[2] != "--sha256" {
		return errors.New("ipdb_verify_usage")
	}
	report, err := core.VerifyLocalIPDatabase(args[1], args[3])
	if err != nil {
		return err
	}
	if json.NewEncoder(out).Encode(report) != nil {
		return errors.New("ipdb_verify_unavailable")
	}
	return nil
}
