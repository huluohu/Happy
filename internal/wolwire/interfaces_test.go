package wolwire

import (
	"errors"
	"net"
	"reflect"
	"testing"
)

type fixtureAddress string

func (a fixtureAddress) Network() string { return "fixture" }
func (a fixtureAddress) String() string  { return string(a) }
func TestSyntheticInventoryCollection(t *testing.T) {
	interfaces := []net.Interface{{Index: 3, Name: "en-test", Flags: net.FlagUp | net.FlagBroadcast}, {Index: 4, Name: "down-test"}}
	list := func() ([]net.Interface, error) { return interfaces, nil }
	addresses := func(i net.Interface) ([]net.Addr, error) {
		if i.Index == 3 {
			return []net.Addr{fixtureAddress("192.168.42.1/24"), fixtureAddress("2001:db8::1/64")}, nil
		}
		return []net.Addr{fixtureAddress("192.168.42.2/24")}, nil
	}
	got, err := collectInterfaces(list, addresses)
	requireCode(t, err, "")
	want := inventory(testAddress(), InterfaceAddress{Index: 4, Name: "down-test", SourceIPv4: "192.168.42.2", SubnetCIDR: "192.168.42.0/24"})
	want.AddressCount = 3
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("%#v != %#v", got, want)
	}
	_, err = collectInterfaces(func() ([]net.Interface, error) { return nil, errors.New("kernel") }, addresses)
	requireCode(t, err, "wol_interface_unavailable")
	_, err = collectInterfaces(func() ([]net.Interface, error) { return make([]net.Interface, 65), nil }, addresses)
	requireCode(t, err, "wol_interface_limit")
	_, err = collectInterfaces(list, func(net.Interface) ([]net.Addr, error) { return nil, errors.New("kernel") })
	requireCode(t, err, "wol_interface_unavailable")
	_, err = collectInterfaces(list, func(net.Interface) ([]net.Addr, error) { return make([]net.Addr, 257), nil })
	requireCode(t, err, "wol_interface_limit")
	for _, value := range []net.Addr{nil, fixtureAddress("invalid")} {
		got, err = collectInterfaces(list, func(net.Interface) ([]net.Addr, error) { return []net.Addr{value}, nil })
		requireCode(t, err, "wol_interface_unavailable")
		if !reflect.DeepEqual(got, InterfaceInventory{}) {
			t.Fatal("partial inventory")
		}
	}
}

func TestInventoryRejectsContradictoryAllFamilyMetadata(t *testing.T) {
	t.Run("address without interfaces", func(t *testing.T) {
		_, err := EligibleInterfaces(InterfaceInventory{AddressCount: 1}, testPolicy())
		requireCode(t, err, "wol_interface_unavailable")
	})
	cases := []struct {
		name       string
		interfaces []net.Interface
	}{
		{"duplicate index", []net.Interface{{Index: 3, Name: "one"}, {Index: 3, Name: "two"}}},
		{"duplicate name", []net.Interface{{Index: 3, Name: "one"}, {Index: 4, Name: "one"}}},
		{"duplicate identical interface", []net.Interface{{Index: 3, Name: "one"}, {Index: 3, Name: "one"}}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, err := collectInterfaces(func() ([]net.Interface, error) { return tc.interfaces, nil }, func(net.Interface) ([]net.Addr, error) { return []net.Addr{fixtureAddress("2001:db8::1/64")}, nil })
			requireCode(t, err, "wol_interface_unavailable")
			if !reflect.DeepEqual(got, InterfaceInventory{}) {
				t.Fatal("partial inventory")
			}
		})
	}
}
