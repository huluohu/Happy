package main

import (
	"encoding/json"
	"errors"
	"happy.local/happy/internal/core"
	"io"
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
