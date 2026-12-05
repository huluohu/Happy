package main

import (
	"bytes"
	"context"
	"strings"
	"testing"
)

func TestFRPLocalRejectsUnboundBinariesAndAmbiguousPorts(t *testing.T) {
	base := []string{"--frps-binary=/owned/frps", "--frps-sha256=" + strings.Repeat("1", 64), "--frpc-binary=/owned/frpc", "--frpc-sha256=" + strings.Repeat("2", 64), "--control-port=14441", "--relay-port=14442", "--target-port=14443"}
	for _, bad := range [][]string{nil, append(append([]string{}, base...), "--relay-port=14444"), append(append([]string{}, base[:6]...), "--target-port=14442"), base} {
		var out bytes.Buffer
		if err := runLocalFRP(context.Background(), bad, &out); err == nil || out.Len() != 0 {
			t.Fatalf("unsafe request admitted: %v", err)
		}
	}
}
