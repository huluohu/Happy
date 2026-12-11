//go:build !linux

package main

import (
	"errors"
	"io"
)

const frpNamedInitCommand = "frp-named-init"

var errNamedRelayBinding = errors.New("frp_named_relay_binding_unavailable")

func runFRPNamedInit([]string, io.Writer) error { return errNamedRelayBinding }
