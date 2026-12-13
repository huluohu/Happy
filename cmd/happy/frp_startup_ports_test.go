package main

import "testing"

func TestManagedFRPHTTP01BindReservation(t *testing.T) {
	var options frpNamedStartupOptions
	if options.http01.conflicts("visitor", "127.0.0.1", 18480) {
		t.Fatal("unexpected reservation without automatic renewal")
	}
	options.reserved = []int{14445}
	options.reserveHTTP01(18480)
	if len(options.reserved) != 2 || options.reserved[0] != 14445 || options.reserved[1] != 18480 {
		t.Fatal("lost named listener reservations")
	}
	for _, tt := range []struct {
		role, relay string
		local       int
		want        bool
	}{
		{"visitor", "127.0.0.1", 18480, true},
		{"visitor", "192.168.1.11", 18480, true},
		{"visitor", "127.0.0.1", 18481, false},
		{"relay", "127.0.0.1", 18480, true},
		{"relay", "127.0.0.1", 18481, false},
		{"relay", "192.168.1.11", 18480, false},
		{"relay", "127.0.0.2", 18480, false},
		{"connector", "127.0.0.1", 0, false},
	} {
		if got := options.http01.conflicts(tt.role, tt.relay, tt.local); got != tt.want {
			t.Errorf("reservation %v: got %t", tt, got)
		}
	}
}
