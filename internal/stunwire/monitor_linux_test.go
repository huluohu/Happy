package stunwire

import (
	"net"
	"net/netip"
	"testing"
	"time"
)

func TestMonitorUDPOwnedPeerStartsAfterFirstSample(t *testing.T) {
	before, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	addr := before.LocalAddr().(*net.UDPAddr)
	if err := before.Close(); err != nil {
		t.Fatal(err)
	}
	type report struct {
		out UDPMonitorResult
		err error
	}
	reports := make(chan report, 1)
	go func() {
		out, err := MonitorUDPFrom(t.Context(), "loopback", addr.String(), "127.0.0.1", 2, 2*time.Second)
		reports <- report{out, err}
	}()
	time.Sleep(350 * time.Millisecond)
	listener, err := net.ListenUDP("udp4", addr)
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	if err := listener.SetReadDeadline(time.Now().Add(3 * time.Second)); err != nil {
		t.Fatal(err)
	}
	var packet [MaxPacket]byte
	n, source, err := listener.ReadFromUDP(packet[:])
	if err != nil {
		select {
		case r := <-reports:
			t.Fatalf("scheduled recovery sample never arrived: %v (%+v)", r.err, r.out)
		default:
			t.Fatal(err)
		}
	}
	response := responseTo(t, packet[:n], source)
	if _, err := listener.WriteToUDP(response, source); err != nil {
		t.Fatal(err)
	}
	select {
	case r := <-reports:
		out := r.out
		if r.err != nil || len(out.Samples) != 2 {
			t.Fatalf("monitor did not preserve both scheduled outcomes: %+v, %v", out, r.err)
		}
		if out.Samples[0].Status != "unavailable" || out.Samples[0].Mapped != "" ||
			out.Samples[1].Status != "observed" || out.Samples[1].Comparison != "initial" ||
			out.Observed != 1 || out.TimedOut != 0 || out.Unavailable != 1 || out.MappingChanges != 0 {
			t.Fatalf("monitor fabricated evidence or misclassified startup recovery: %+v", out)
		}
		if got, err := netip.ParseAddrPort(out.Local); err != nil || got != canonicalLocal(source.AddrPort()) {
			t.Fatalf("wrong actual source socket: %v vs %v (%v)", got, source, err)
		}
	case <-time.After(time.Second):
		t.Fatal("monitor failed to report recovered sample")
	}
}
