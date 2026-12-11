package main

import (
	"bytes"
	"errors"
	"io"
	"os"
	"reflect"
	"testing"
)

func TestDockerStorageObserverCLIExactFlags(t *testing.T) {
	accepted := []string{
		"--mount-id=8", "--inode=987", "--protocol=1",
		"--device=0", "--role=media", "--pid1-start-ticks=825",
	}
	var output bytes.Buffer
	next := []string{"snapshot", "1", "media", "825", "0", "987", "8"}
	body := "happy-live-storage-v1 media 825 0 987 8 987 990 10 1 11 2 3\nabc"
	calls := 0
	run := func(args []string, out io.Writer) error {
		calls++
		if !reflect.DeepEqual(args, next) {
			t.Fatalf("unexpected delegated arguments %q", args)
		}
		_, err := io.WriteString(out, body)
		return err
	}
	if err := runDockerStorageObserverWith(accepted, &output, run); err != nil {
		t.Fatal(err)
	}
	if output.String() != body || calls != 1 {
		t.Fatal("observer frame did not pass through unchanged")
	}
	output.Reset()
	for i, value := range map[int]string{
		0: "--mount-id=0", 1: "--inode=01", 2: "--protocol=2",
		3: "--device=18446744073709551616", 4: "--role=/var/lib/happy",
		5: "--pid1-start-ticks=0",
	} {
		bad := append([]string(nil), accepted...)
		bad[i] = value
		if err := runDockerStorageObserverWith(bad, &output, run); !errors.Is(err, errDockerStorageObserverUsage) {
			t.Fatalf("not refused: %s (%v)", value, err)
		}
	}
	for _, bad := range [][]string{
		append(append([]string(nil), accepted...), "--path=/etc/passwd"),
		append(append([]string(nil), accepted...), "--command=id"),
		append(append([]string(nil), accepted[:5]...), "--role=app"),
		append(append([]string(nil), accepted[:5]...), "--pid1-start-ticks"),
		append(append([]string(nil), accepted[:5]...), "--pid1-start-ticks="+string(bytes.Repeat([]byte{'1'}, 5000))),
	} {
		if err := runDockerStorageObserverWith(bad, &output, run); !errors.Is(err, errDockerStorageObserverUsage) {
			t.Fatalf("unexpected argument list accepted (%v)", err)
		}
	}
	if output.Len() != 0 || calls != 1 {
		t.Fatal("rejected request reached observer or produced bytes")
	}
}

func TestDockerStorageObserverCLIRefusesBeforeService(t *testing.T) {
	original := os.Args
	t.Cleanup(func() { os.Args = original })
	for _, args := range [][]string{
		{"happy", dockerStorageObserveCommand, "--listen=127.0.0.1:16666"},
		{"happy", "-data", "/var/lib/happy", dockerStorageObserveCommand},
		{"happy", dockerStorageObserveCommand, dockerStorageObserveCommand},
	} {
		os.Args = args
		if err := run(); !errors.Is(err, errDockerStorageObserverUsage) {
			t.Fatalf("invalid observer dispatch went beyond argument checks: %v", err)
		}
	}
}

// An existing explicit subcommand owns its operands, even when an opaque name
// is lexically identical to another command. The deliberately invalid port
// reaches the ordinary catalog validator without a TTY prompt or network.
func TestDockerStorageObserverCLIPreservesCatalogOpaqueName(t *testing.T) {
	original := os.Args
	t.Cleanup(func() { os.Args = original })
	for _, name := range []string{"ordinary-tool-name", dockerStorageObserveCommand} {
		os.Args = []string{"happy", "mcp-catalog", "--call-reviewed-local-tool", name,
			"--no-auth-loopback-catalog", "not-a-port"}
		if err := run(); err == nil || err.Error() != "mcp_local_tool_invalid_target" {
			t.Fatalf("catalog operand was intercepted: %v", err)
		}
	}
}
