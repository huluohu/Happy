package main

import (
	"context"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestDockerIndependentContainerActualSocketRejectsUnapprovedLoopbackPeer(t *testing.T) {
	base, e := net.Listen("tcp4", "127.0.0.1:0")
	if e != nil {
		t.Fatal(e)
	}
	defer base.Close()
	allow, e := managementNetworkAdmission("172.30.0.0/24")
	if e != nil {
		t.Fatal(e)
	}
	gate := &managementListener{Listener: base, allow: allow}
	accepted := make(chan net.Conn, 1)
	done := make(chan error, 1)
	go func() {
		c, e := gate.Accept()
		if e != nil {
			done <- e
			return
		}
		accepted <- c
	}()
	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Second)
	defer cancel()
	denied, e := (&net.Dialer{LocalAddr: &net.TCPAddr{IP: net.IPv4(127, 0, 0, 2)}}).DialContext(ctx, "tcp4", base.Addr().String())
	if e != nil {
		t.Fatal("owned loopback socket unavailable", e)
	}
	defer denied.Close()
	denied.SetReadDeadline(time.Now().Add(time.Second))
	var b [1]byte
	if _, e = denied.Read(b[:]); e == nil {
		t.Fatal("unapproved peer admitted")
	} else if n, ok := e.(net.Error); ok && n.Timeout() {
		t.Fatal("denied socket remained open")
	}
	select {
	case c := <-accepted:
		c.Close()
		t.Fatal("gate forwarded rejected peer")
	default:
	}
	good, e := net.DialTimeout("tcp4", base.Addr().String(), time.Second)
	if e != nil {
		t.Fatal(e)
	}
	defer good.Close()
	select {
	case c := <-accepted:
		defer c.Close()
		if c.RemoteAddr().(*net.TCPAddr).IP.String() != "127.0.0.1" {
			t.Fatal("wrong peer passed")
		}
	case e := <-done:
		t.Fatal(e)
	case <-ctx.Done():
		t.Fatal("valid loopback did not pass after rejection")
	}
}
func TestDockerIndependentContainerBadFlagsFailBeforePrivateInputAndState(t *testing.T) {
	for _, tc := range []struct {
		name string
		args []string
		want string
	}{
		{"no-cidr", []string{"--container-bind=0.0.0.0:24431"}, "docker_container_management_required"},
		{"empty-bind", []string{"--container-bind=", "--container-management-network=172.30.0.0/24"}, "docker_container_management_required"},
		{"empty-cidr", []string{"--container-bind=0.0.0.0:24431", "--container-management-network="}, "docker_container_management_required"},
		{"unmasked", []string{"--container-bind=0.0.0.0:24431", "--container-management-network=172.30.0.4/24"}, "docker_container_management_required"},
		{"plaintext", []string{"--container-bind=0.0.0.0:24431", "--container-management-network=172.30.0.0/24", "--management-origin=http://localhost:24431"}, "docker_deployment_invalid"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
			defer cancel()
			data := filepath.Join(t.TempDir(), "not-created")
			args := []string{"-test.run=^TestRcloneCLIHelperProcess$", "--", "--data=" + data, "--listen=127.0.0.1:24431", "--management-origin=https://localhost:24431", "--management-tls-input=/nonexistent-owned-fixture", "--docker-input=/nonexistent-owned-fixture"}
			args = append(args, tc.args...)
			cmd := exec.CommandContext(ctx, os.Args[0], args...)
			cmd.Env = append(os.Environ(), "HAPPY_TEST_RCLONE_CLI=1")
			out, e := cmd.CombinedOutput()
			if e == nil || !strings.Contains(string(out), tc.want) {
				t.Fatal(e, string(out))
			}
			if _, e = os.Lstat(data); !os.IsNotExist(e) {
				t.Fatal("bad admission wrote state", e)
			}
		})
	}
}
