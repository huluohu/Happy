package main

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net"
	"testing"
	"time"
)

func TestSTUNMonitorRejectsUnboundedOrTCPAndDoesNotPrintPartialResult(t *testing.T) {
	base := []string{"--scope=loopback", "--transport=udp", "--server=127.0.0.1:3478"}
	for _, extras := range [][]string{
		{"--count=2"}, {"--interval=2s"}, {"--count=1", "--interval=2s"},
		{"--count=7", "--interval=2s"}, {"--count=02", "--interval=2s"},
		{"--count=2", "--interval=1s"}, {"--count=2", "--interval=31s"},
		{"--count=2", "--interval=2.5s"}, {"--count=2", "--interval=2s", "--transport=tcp"},
	} {
		var out bytes.Buffer
		if e := runSTUNDiagnose(context.Background(), append(append([]string{}, base...), extras...), &out); e == nil || out.Len() != 0 {
			t.Fatalf("accepted %q: %v %q", extras, e, &out)
		}
	}
	var out bytes.Buffer
	tcp := []string{"--scope=loopback", "--transport=tcp", "--server=127.0.0.1:3478", "--count=2", "--interval=2s"}
	if err := runSTUNDiagnose(context.Background(), tcp, &out); err == nil || out.Len() != 0 {
		t.Fatal("accepted TCP monitor", err, &out)
	}
}

func TestSTUNMonitorRecordsMissedSamplesWithoutReopeningSocket(t *testing.T) {
	conn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	if err = conn.SetReadDeadline(time.Now().Add(6 * time.Second)); err != nil {
		t.Fatal(err)
	}
	received := make(chan []stunWireSample, 1)
	go func() {
		samples := []stunWireSample{}
		for i := 0; i < 2; i++ {
			packet := make([]byte, 64)
			n, src, e := conn.ReadFromUDP(packet)
			if e != nil || n != 28 {
				break
			}
			samples = append(samples, stunWireSample{src.String(), string(packet[8:20])})
		}
		received <- samples
	}()
	var out bytes.Buffer
	err = runSTUNDiagnose(context.Background(), []string{
		"--scope=loopback", "--transport=udp", "--server=" + conn.LocalAddr().String(),
		"--count=2", "--interval=2s", "--show-local",
	}, &out)
	if err != nil {
		t.Fatal(err)
	}
	var value struct {
		Scope, Transport, Local string
		Samples                 []struct {
			Sample int
			Status string
			Mapped string
		}
	}
	decoder := json.NewDecoder(&out)
	if err := decoder.Decode(&value); err != nil || decoder.Decode(new(any)) != io.EOF ||
		value.Scope != "loopback" || value.Transport != "udp" || len(value.Samples) != 2 {
		t.Fatal("invalid monitor result", value, err)
	}
	for i, s := range value.Samples {
		if s.Sample != i+1 || s.Status != "timeout" || s.Mapped != "" {
			t.Fatal("unexpected false mapping", s)
		}
	}
	packets := <-received
	if len(packets) != 2 || value.Local != packets[0].remote || packets[0].remote != packets[1].remote || packets[0].transaction == packets[1].transaction {
		t.Fatal("expected reported local endpoint, one source socket and fresh transactions", value.Local, packets)
	}
}

type stunWireSample struct{ remote, transaction string }

func TestSTUNMonitorCancelStopsBetweenSamples(t *testing.T) {
	c, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	_ = c.SetReadDeadline(time.Now().Add(5 * time.Second))
	ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
	defer cancel()
	packets := make(chan int, 1)
	go func() {
		datagram := make([]byte, 64)
		n, _, _ := c.ReadFromUDP(datagram)
		if n == 28 {
			cancel()
		}
		_ = c.SetReadDeadline(time.Now().Add(300 * time.Millisecond))
		next, _, _ := c.ReadFromUDP(datagram)
		packets <- n + next
	}()
	var out bytes.Buffer
	err = runSTUNDiagnose(ctx, []string{
		"--scope=loopback", "--transport=udp", "--server=" + c.LocalAddr().String(),
		"--count=3", "--interval=2s",
	}, &out)
	if err == nil || err.Error() != "stun_cancelled" || out.Len() != 0 || <-packets != 28 {
		t.Fatal("cancellation leaked a partial result or a subsequent packet", err, &out)
	}
}
