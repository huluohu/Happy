//go:build linux

package main

import (
	"bufio"
	"context"
	"encoding/binary"
	"fmt"
	"os"
	"strconv"
	"strings"
)

// Confirm the port belongs to this exact managed child, before and after
// checking the fixed response. A running frpc process alone does not prove it
// owns the visitor port or can reach the configured service.
func managedFRPReadiness(ctx context.Context, pid, port int, expected string) string {
	if ctx.Err() != nil {
		return ""
	}
	process, err := os.OpenRoot("/proc/" + strconv.Itoa(pid))
	if err != nil {
		return ""
	}
	defer process.Close()
	before := managedFRPListener(process, port)
	if before == "" || ctx.Err() != nil {
		return ""
	}
	// The passive observation serves arbitrary private TCP services without
	// connecting to the visitor or sending any data through the tunnel.
	if expected == "" {
		return "listener-bound"
	}
	match := frpPeerProbe(ctx, port, expected)
	if ctx.Err() != nil || managedFRPListener(process, port) != before {
		return ""
	}
	if match {
		return "probe-match"
	}
	return "probe-failed"
}

func managedFRPListener(process *os.Root, port int) string {
	tcp, err := process.Open("net/tcp")
	if err != nil {
		return ""
	}
	defer tcp.Close()
	listen := fmt.Sprintf("%08X:%04X", binary.NativeEndian.Uint32([]byte{127, 0, 0, 1}), port)
	var candidate string
	scan := bufio.NewScanner(tcp)
	for n := 0; scan.Scan(); n++ {
		if n > 8192 {
			return ""
		}
		fields := strings.Fields(scan.Text())
		if len(fields) < 10 || fields[1] != listen || fields[3] != "0A" {
			continue
		}
		ino, err := strconv.ParseUint(fields[9], 10, 64)
		if err != nil || ino == 0 || candidate != "" {
			return ""
		}
		candidate = "socket:[" + fields[9] + "]"
	}
	if scan.Err() != nil || candidate == "" {
		return ""
	}
	f, err := process.Open("fd")
	if err != nil {
		return ""
	}
	defer f.Close()
	for n := 0; n < 8192; n += 64 {
		names, err := f.Readdirnames(64)
		for _, name := range names {
			link, e := process.Readlink("fd/" + name)
			if e == nil && link == candidate {
				return candidate
			}
		}
		if err != nil || len(names) == 0 {
			break
		}
	}
	return ""
}
