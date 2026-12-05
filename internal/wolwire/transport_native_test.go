//go:build darwin || linux

package wolwire

import (
	"bytes"
	"context"
	"errors"
	"net"
	"reflect"
	"syscall"
	"testing"
	"time"
)

func TestNativeSetupConfinementAndClosure(t *testing.T) {
	for _, failure := range []string{"", "socket", "nonblock", "bind", "broadcast", "confine"} {
		t.Run(failure, func(t *testing.T) {
			events := []string{}
			calls := 0
			closes := 0
			failureError := errors.New("private OS detail")
			step := func(name string) error {
				events = append(events, name)
				if name == failure {
					return failureError
				}
				return nil
			}
			packet, _ := MagicPacket(testConfig().MAC)
			target := testTarget()
			target.Config.Mode = "directed-broadcast"
			target.Config.DestinationIPv4 = "192.168.42.255"
			system := socketSystem{
				socket: func() (int, error) { return 42, step("socket") }, closeOnExec: func(fd int) {
					if fd != 42 {
						t.Fatal(fd)
					}
					events = append(events, "cloexec")
				},
				nonblock: func(fd int) error { return step("nonblock") }, bind: func(fd int, source [4]byte) error {
					if source != [4]byte{192, 168, 42, 1} {
						t.Fatal(source)
					}
					return step("bind")
				},
				broadcast: func(fd int) error { return step("broadcast") }, confine: func(fd, index int, source [4]byte) ([]byte, error) {
					if index != 3 || source != [4]byte{192, 168, 42, 1} {
						t.Fatal("wrong confinement")
					}
					return []byte("control"), step("confine")
				},
				send: func(fd int, payload, control []byte, destination [4]byte, port int) (int, error) {
					calls++
					if !bytes.Equal(payload, packet[:]) || string(control) != "control" || destination != [4]byte{192, 168, 42, 255} || port != 9 {
						t.Fatal("write arguments")
					}
					return 102, nil
				},
				close: func(fd int) error { closes++; return nil },
			}
			a := testAdapter(func(target Target, packet [102]byte) (payloadSocket, error) {
				return newNativeSocket(target, packet, system)
			})
			sender, err := a.Prepare(context.Background(), target, packet)
			if failure != "" {
				requireCode(t, err, "wol_prepare_failed")
				if sender != nil || calls != 0 || closes != map[bool]int{true: 0, false: 1}[failure == "socket"] {
					t.Fatal("failed setup leaked or invoked", closes, calls)
				}
				return
			}
			requireCode(t, err, "")
			if !reflect.DeepEqual(events, []string{"socket", "cloexec", "nonblock", "bind", "broadcast", "confine"}) || calls != 0 {
				t.Fatal(events)
			}
			if got := sender.WriteOnce(time.Now().Add(time.Second)); got != (SendResult{Accepted102, ""}) {
				t.Fatal(got)
			}
			_ = sender.Close()
			if calls != 1 || closes != 1 {
				t.Fatal(calls, closes)
			}
		})
	}
}

func TestNativeErrnosAreNeverRetried(t *testing.T) {
	for _, failure := range []error{syscall.EINTR, syscall.EAGAIN, syscall.ENETUNREACH, syscall.EINVAL} {
		t.Run(failure.Error(), func(t *testing.T) {
			socket := &fakeSocket{writeFn: func(time.Time) (int, error) { return 0, failure }}
			sender := prepareFake(t, context.Background(), socket)
			want := SendResult{InvokedUncertain, "wol_send_unknown"}
			if sender.WriteOnce(time.Now().Add(time.Second)) != want || sender.WriteOnce(time.Time{}) != want || socket.writes.Load() != 1 {
				t.Fatal("retried or misclassified")
			}
		})
	}
}

func TestOwnedLoopbackOneDatagram(t *testing.T) {
	receiver, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatal(err)
	}
	defer receiver.Close()
	port := receiver.LocalAddr().(*net.UDPAddr).Port
	if port < 1024 {
		t.Fatal("fixture requires high port")
	}
	// This owned fixture exercises the production native bind/confinement/send
	// path only. Logical index 1 is supplied explicitly, never discovered. Its
	// loopback tuple intentionally bypasses user-profile policy; no LAN send.
	target := testTarget()
	target.InterfaceIndex = 1
	target.Config.SourceIPv4 = "127.0.0.1"
	target.Config.DestinationIPv4 = "127.0.0.1"
	target.Config.Port = port
	packet, _ := MagicPacket(target.Config.MAC)
	socket, err := openPlatformSocket(target, packet)
	if err != nil {
		if socket != nil {
			_ = socket.Close()
		}
		t.Fatal(err)
	}
	sender := &preparedSender{ctx: context.Background(), socket: socket}
	defer sender.Close()
	want := SendResult{Accepted102, ""}
	if got := sender.WriteOnce(time.Now().Add(time.Second)); got != want {
		t.Fatal(got)
	}
	buffer := make([]byte, 2048)
	if err := receiver.SetReadDeadline(time.Now().Add(2 * time.Second)); err != nil {
		t.Fatal(err)
	}
	n, source, err := receiver.ReadFromUDP(buffer)
	if err != nil {
		t.Fatal(err)
	}
	expected := append(bytes.Repeat([]byte{0xff}, 6), bytes.Repeat([]byte{0x02, 0xab, 0xcd, 0xef, 0x12, 0x34}, 16)...)
	if n != 102 || !bytes.Equal(buffer[:n], expected) || !source.IP.Equal(net.IPv4(127, 0, 0, 1)) {
		t.Fatal("payload or source mismatch", n, source)
	}
	for n := 0; n < 10; n++ {
		if sender.WriteOnce(time.Time{}) != want {
			t.Fatal("repeat changed result")
		}
	}
	_ = sender.Close()
	if err := receiver.SetReadDeadline(time.Now().Add(300 * time.Millisecond)); err != nil {
		t.Fatal(err)
	}
	n, _, err = receiver.ReadFromUDP(buffer)
	if networkError, ok := err.(net.Error); !ok || !networkError.Timeout() {
		t.Fatalf("unexpected second datagram n=%d err=%v", n, err)
	}
}
