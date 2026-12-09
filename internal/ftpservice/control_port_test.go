package ftpservice

import (
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"net"
	"strconv"
	"testing"
)

func TestFTPSControlPortOverlapRejectedAndCorrectedEndpointTransfers(t *testing.T) {
	existing, clientTLS, auth := fixture(t, tls.VersionTLS13)
	serverTLS := existing.tls.Clone()
	serverTLS.GetConfigForClient = nil
	config := existing.cfg
	port := freePort(t)
	config.ControlListen = net.JoinHostPort("127.0.0.1", strconv.Itoa(port))
	config.PassiveFirst, config.PassiveLast = port, port
	if _, err := ResolveConfig(config); err != nil {
		t.Fatalf("legacy persisted conflict must remain readable for repair: %v", err)
	}
	if _, err := ResolveLaunchConfig(config); !errors.Is(err, ErrPolicy) {
		t.Errorf("saved FTPS policy accepted a control port which consumes the only passive port: %v", err)
	}
	conflict, err := Start(t.Context(), config, serverTLS, auth, existing.resources)
	if conflict != nil {
		// Observe the exact client-visible failure, not just the accepted config.
		client := dial(t, conflict.Address(), clientTLS.Clone(), "alice")
		if err := client.ctrl.PrintfLine("EPSV"); err != nil {
			t.Fatal(err)
		}
		code, _, err := client.ctrl.ReadResponse(0)
		t.Logf("incorrectly started control listener answered EPSV with %d (%v)", code, err)
		_ = conflict.Close(context.Background())
	}
	if !errors.Is(err, ErrPolicy) {
		t.Errorf("invalid FTPS service reached startup rather than rejecting policy: %v", err)
	}
	// The same explicitly configured control port remains usable. Correct only
	// the passive port and require exact TLS data-path bytes.
	l, err := net.Listen("tcp4", config.ControlListen)
	if err != nil {
		t.Fatalf("conflicting setup changed control port custody: %v", err)
	}
	passive := freePort(t)
	_ = l.Close()
	config.PassiveFirst, config.PassiveLast = passive, passive
	correct, err := Start(t.Context(), config, serverTLS, auth, existing.resources)
	if err != nil {
		t.Fatal(err)
	}
	defer correct.Close(context.Background())
	client := dial(t, correct.Address(), clientTLS.Clone(), "alice")
	want := []byte("owned corrected passive port\x00\xa5")
	if _, resumed := client.data(t, "STOR /corrected.bin", want); !resumed {
		t.Fatal("corrected port did not preserve upload session binding")
	}
	got, resumed := client.data(t, "RETR /corrected.bin", nil)
	if !resumed || !bytes.Equal(got, want) {
		t.Fatal("corrected port did not preserve exact download bytes and session binding")
	}
}

func TestFTPSAutomaticControlPortDoesNotConsumePassiveSocket(t *testing.T) {
	for _, fail := range []bool{false, true} {
		name := "retry_and_release"
		if fail {
			name = "failed_retry_releases"
		}
		t.Run(name, func(t *testing.T) {
			calls := 0
			port := freePort(t)
			reserved := net.JoinHostPort("127.0.0.1", strconv.Itoa(port))
			cfg := Config{ControlListen: "127.0.0.1:0", PassiveFirst: port, PassiveLast: port}
			bindError := errors.New("synthetic retry unavailable")
			control, err := listenControl(cfg, func(network, address string) (net.Listener, error) {
				if network != "tcp4" || address != cfg.ControlListen {
					t.Fatal("changed configured bind", network, address)
				}
				calls++
				if calls == 1 {
					return net.Listen(network, reserved)
				}
				if fail {
					return nil, bindError
				}
				return net.Listen(network, address)
			})
			if calls != 2 {
				t.Fatalf("expected bounded retry, got %d binds", calls)
			}
			if fail {
				if control != nil || !errors.Is(err, bindError) {
					t.Fatal("bind failure not returned", err)
				}
			} else {
				if err != nil || control == nil {
					t.Fatal("automatic bind failed", err)
				}
				defer control.Close()
				if control.Addr().String() == reserved {
					t.Fatal("automatic control consumed reserved passive port")
				}
			}
			passive, err := net.Listen("tcp4", reserved)
			if err != nil {
				t.Fatal("temporary collision socket leaked", err)
			}
			defer passive.Close()
		})
	}
}
