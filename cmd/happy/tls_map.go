package main

import (
	"encoding/json"
	"errors"
	"flag"
	"io"

	"happy.local/happy/internal/core"
)

const tlsMapCommand = "tls-map"

var errTLSMapUsage = errors.New("tls_map_usage")

func runTLSMap(args []string, output io.Writer) error {
	if len(args) == 0 || args[0] != "resolve" {
		return errTLSMapUsage
	}
	fs := flag.NewFlagSet(tlsMapCommand, flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	var directory, host string
	selector := func(dst *string) func(string) error {
		return func(value string) error {
			if *dst != "" || value == "" {
				return errTLSMapUsage
			}
			*dst = value
			return nil
		}
	}
	fs.Func("directory", "", selector(&directory))
	fs.Func("host", "", selector(&host))
	if fs.Parse(args[1:]) != nil || fs.NArg() != 0 || directory == "" || host == "" {
		return errTLSMapUsage
	}
	pair, err := core.ResolveNativeACMEMappedPair(directory, host)
	if err != nil {
		return err
	}
	if err := json.NewEncoder(output).Encode(pair); err != nil {
		return errors.New("tls_map_receipt_unavailable")
	}
	return nil
}
