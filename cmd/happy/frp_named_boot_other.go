//go:build !linux

package main

import (
	"context"
	"errors"
	"io"
)

const frpNamedNativeCheckCommand = "frp-named-native-check"
const frpNamedInitCommand = "frp-named-init"
const frpNamedChooseCommand = "frp-named-choose"

var errNamedRelayBinding = errors.New("frp_named_relay_binding_unavailable")

func runFRPNamedNativeCheck([]string) error                        { return errNamedRelayBinding }
func runFRPNamedInit([]string, io.Writer) error                    { return errNamedRelayBinding }
func runFRPNamedChoose(context.Context, []string, io.Writer) error { return errNamedRelayBinding }
