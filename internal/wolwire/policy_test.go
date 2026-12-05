package wolwire

import (
	"fmt"
	"net/netip"
	"reflect"
	"sort"
	"strings"
	"testing"
)

func testConfig() Config {
	return Config{MAC: "02:ab:cd:ef:12:34", InterfaceName: "en-test", SourceIPv4: "192.168.42.1", SubnetCIDR: "192.168.42.0/24", Mode: "unicast", DestinationIPv4: "192.168.42.2", Port: 9}
}
func testPolicy() Policy { return Policy{ManagementPort: 16666} }
func testAddress() InterfaceAddress {
	return InterfaceAddress{Index: 3, Name: "en-test", SourceIPv4: "192.168.42.1", SubnetCIDR: "192.168.42.0/24", Up: true, Broadcast: true}
}
func inventory(rows ...InterfaceAddress) InterfaceInventory {
	aliases := map[string]bool{}
	indexes := map[int]bool{}
	for _, row := range rows {
		aliases[row.SourceIPv4] = true
		indexes[row.Index] = true
	}
	local := make([]string, 0, len(aliases))
	for alias := range aliases {
		local = append(local, alias)
	}
	sort.Slice(local, func(i, j int) bool { return netip.MustParseAddr(local[i]).Less(netip.MustParseAddr(local[j])) })
	return InterfaceInventory{InterfaceCount: len(indexes), AddressCount: len(rows), Addresses: rows, LocalIPv4: local}
}
func testTarget() Target {
	return Target{Config: testConfig(), InterfaceIndex: 3, PayloadBytes: 102, Datagrams: 1}
}
func requireCode(t *testing.T, err error, want string) {
	t.Helper()
	if want == "" {
		if err != nil {
			t.Fatal(err)
		}
		return
	}
	if err == nil || err.Error() != want {
		t.Fatalf("code: got %v want %s", err, want)
	}
}

func TestWOLTargetAndInterfacePolicy(t *testing.T) {
	t.Run("normalization", func(t *testing.T) {
		c := testConfig()
		c.MAC = "02-AB-CD-EF-12-34"
		got, err := NormalizeConfig(c)
		requireCode(t, err, "")
		if got != testConfig() || c.MAC != "02-AB-CD-EF-12-34" {
			t.Fatal("normalization mutated or changed other fields")
		}
		cases := []struct {
			name   string
			change func(*Config)
		}{
			{"zero port", func(c *Config) { c.Port = 0 }}, {"other port", func(c *Config) { c.Port = 16666 }},
			{"public", func(c *Config) { c.SubnetCIDR = "192.0.0.0/8" }}, {"partial private", func(c *Config) { c.SubnetCIDR = "192.168.0.0/15" }},
			{"unmasked", func(c *Config) { c.SubnetCIDR = "192.168.42.1/24" }}, {"mapped", func(c *Config) { c.SourceIPv4 = "::ffff:192.168.42.1" }},
			{"source zone", func(c *Config) { c.SourceIPv4 = "192.168.42.1%en-test" }}, {"leading zero", func(c *Config) { c.DestinationIPv4 = "192.168.042.2" }},
			{"outside", func(c *Config) { c.DestinationIPv4 = "192.168.43.2" }}, {"limited broadcast", func(c *Config) { c.DestinationIPv4 = "255.255.255.255" }},
			{"multicast", func(c *Config) { c.DestinationIPv4 = "224.0.0.1" }}, {"network", func(c *Config) { c.DestinationIPv4 = "192.168.42.0" }},
			{"broadcast unicast", func(c *Config) { c.DestinationIPv4 = "192.168.42.255" }}, {"same source", func(c *Config) { c.DestinationIPv4 = c.SourceIPv4 }},
			{"source network", func(c *Config) { c.SourceIPv4 = "192.168.42.0" }}, {"source broadcast", func(c *Config) { c.SourceIPv4 = "192.168.42.255" }},
			{"unknown mode", func(c *Config) { c.Mode = "broadcast" }}, {"wrong broadcast", func(c *Config) { c.Mode = "directed-broadcast" }},
			{"empty name", func(c *Config) { c.InterfaceName = "" }}, {"long name", func(c *Config) { c.InterfaceName = strings.Repeat("x", 64) }},
			{"control name", func(c *Config) { c.InterfaceName = "en\u0085test" }}, {"bad utf8", func(c *Config) { c.InterfaceName = string([]byte{0xff}) }},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				c := testConfig()
				tc.change(&c)
				got, err := NormalizeConfig(c)
				requireCode(t, err, "wol_invalid")
				if got != (Config{}) {
					t.Fatal("partial config")
				}
			})
		}
		for _, subnet := range []struct{ prefix, source, destination string }{{"10.0.0.0/8", "10.0.0.1", "10.255.255.254"}, {"172.16.0.0/12", "172.16.0.1", "172.31.255.254"}, {"192.168.42.0/31", "192.168.42.0", "192.168.42.1"}} {
			c := testConfig()
			c.SubnetCIDR = subnet.prefix
			c.SourceIPv4 = subnet.source
			c.DestinationIPv4 = subnet.destination
			_, err := NormalizeConfig(c)
			requireCode(t, err, "")
		}
		for _, prefix := range []string{"192.168.42.0/31", "192.168.42.1/32"} {
			c := testConfig()
			c.SubnetCIDR = prefix
			c.Mode = "directed-broadcast"
			_, err := NormalizeConfig(c)
			requireCode(t, err, "wol_invalid")
		}
		c = testConfig()
		c.Mode = "directed-broadcast"
		c.DestinationIPv4 = "192.168.42.255"
		_, err = NormalizeConfig(c)
		requireCode(t, err, "")
	})
	t.Run("shared immutable policy", func(t *testing.T) {
		row := testAddress()
		inv := inventory(row)
		before := inventory(row)
		policy := testPolicy()
		rows, err := EligibleInterfaces(inv, policy)
		requireCode(t, err, "")
		want := []InterfaceCandidate{{Index: 3, Name: row.Name, SourceIPv4: row.SourceIPv4, SubnetCIDR: row.SubnetCIDR, CanUnicast: true, CanBroadcast: true}}
		if !reflect.DeepEqual(rows, want) {
			t.Fatalf("rows %v", rows)
		}
		requireCode(t, ValidateTarget(testTarget(), inv, policy), "")
		rows[0].Name = "changed"
		if !reflect.DeepEqual(inv, before) || policy != testPolicy() {
			t.Fatal("mutation")
		}
		for _, change := range []func(*InterfaceAddress){func(r *InterfaceAddress) { r.Up = false }, func(r *InterfaceAddress) { r.Loopback = true }, func(r *InterfaceAddress) { r.PointToPoint = true }, func(r *InterfaceAddress) { r.SubnetCIDR = "192.168.42.0/25" }, func(r *InterfaceAddress) { r.SourceIPv4 = "192.168.42.4" }, func(r *InterfaceAddress) { r.Name = "changed" }, func(r *InterfaceAddress) { r.Index = 4 }} {
			r := row
			change(&r)
			requireCode(t, ValidateTarget(testTarget(), inventory(r), policy), "wol_interface_changed")
		}
		broadcast := testTarget()
		broadcast.Config.Mode = "directed-broadcast"
		broadcast.Config.DestinationIPv4 = "192.168.42.255"
		row.Broadcast = false
		inv = inventory(row)
		rows, err = EligibleInterfaces(inv, policy)
		requireCode(t, err, "")
		if !rows[0].CanUnicast || rows[0].CanBroadcast {
			t.Fatal(rows)
		}
		requireCode(t, ValidateTarget(broadcast, inv, policy), "wol_interface_changed")
		alias := testAddress()
		alias.Index = 4
		alias.Name = "other-down"
		alias.Up = false
		alias.SourceIPv4 = "192.168.42.2"
		requireCode(t, ValidateTarget(testTarget(), inventory(testAddress(), alias), policy), "wol_interface_changed")
	})
	t.Run("management", func(t *testing.T) {
		for _, policy := range []Policy{{ManagementPort: 0}, {ManagementPort: 65536}, {ManagementPort: 9, PrivateNetworkBlocked: true}, {ManagementPort: 16666, ManagementNetwork: netip.MustParsePrefix("192.168.42.1/24")}, {ManagementPort: 16666, ManagementNetwork: netip.MustParsePrefix("8.0.0.0/8")}, {ManagementPort: 16666, ManagementNetwork: netip.PrefixFrom(netip.MustParseAddr("10.0.0.1"), -1)}} {
			rows, err := EligibleInterfaces(inventory(testAddress()), policy)
			requireCode(t, err, "wol_network_blocked")
			if rows != nil {
				t.Fatal("partial rows")
			}
			requireCode(t, ValidateTarget(testTarget(), inventory(testAddress()), policy), "wol_network_blocked")
		}
		for _, prefix := range []string{"192.168.42.128/25", "192.168.0.0/16", "192.168.42.0/24"} {
			p := testPolicy()
			p.ManagementNetwork = netip.MustParsePrefix(prefix)
			rows, err := EligibleInterfaces(inventory(testAddress()), p)
			requireCode(t, err, "")
			if rows == nil || len(rows) != 0 {
				t.Fatal(rows)
			}
			requireCode(t, ValidateTarget(testTarget(), inventory(testAddress()), p), "wol_network_blocked")
		}
		for _, port := range []int{7, 9} {
			p := testPolicy()
			p.ManagementPort = port
			target := testTarget()
			target.Config.Port = port
			requireCode(t, ValidateTarget(target, inventory(testAddress()), p), "wol_network_blocked")
		}
		p := testPolicy()
		p.ManagementNetwork = netip.MustParsePrefix("10.0.0.0/8")
		requireCode(t, ValidateTarget(testTarget(), inventory(testAddress()), p), "")
	})
	t.Run("small subnets and aliases", func(t *testing.T) {
		row := testAddress()
		row.SubnetCIDR = "192.168.42.0/31"
		row.SourceIPv4 = "192.168.42.0"
		target := testTarget()
		target.Config.SubnetCIDR = row.SubnetCIDR
		target.Config.SourceIPv4 = row.SourceIPv4
		target.Config.DestinationIPv4 = "192.168.42.1"
		rows, err := EligibleInterfaces(inventory(row), testPolicy())
		requireCode(t, err, "")
		if len(rows) != 1 || !rows[0].CanUnicast || rows[0].CanBroadcast {
			t.Fatal(rows)
		}
		requireCode(t, ValidateTarget(target, inventory(row), testPolicy()), "")
		peer := row
		peer.Index = 4
		peer.Name = "down-alias"
		peer.Up = false
		peer.SourceIPv4 = "192.168.42.1"
		rows, err = EligibleInterfaces(inventory(row, peer), testPolicy())
		requireCode(t, err, "")
		if rows == nil || len(rows) != 0 {
			t.Fatal(rows)
		}
		requireCode(t, ValidateTarget(target, inventory(row, peer), testPolicy()), "wol_interface_changed")
		row.SubnetCIDR = "192.168.42.0/32"
		rows, err = EligibleInterfaces(inventory(row), testPolicy())
		requireCode(t, err, "")
		if rows == nil || len(rows) != 0 {
			t.Fatal(rows)
		}
		row = testAddress()
		row.SubnetCIDR = "192.168.42.0/30"
		row.Broadcast = false
		peer = row
		peer.Index = 4
		peer.Name = "down-alias"
		peer.SourceIPv4 = "192.168.42.2"
		peer.Up = false
		rows, err = EligibleInterfaces(inventory(row, peer), testPolicy())
		requireCode(t, err, "")
		if len(rows) != 0 {
			t.Fatal(rows)
		}
	})
	t.Run("inventory closed errors", func(t *testing.T) {
		cases := []struct {
			name, code string
			change     func(*InterfaceInventory)
		}{
			{"interface cap", "wol_interface_limit", func(i *InterfaceInventory) { i.InterfaceCount = 65 }}, {"address cap", "wol_interface_limit", func(i *InterfaceInventory) { i.AddressCount = 257 }},
			{"negative count", "wol_interface_unavailable", func(i *InterfaceInventory) { i.InterfaceCount = -1 }}, {"under count", "wol_interface_unavailable", func(i *InterfaceInventory) { i.AddressCount = 0 }},
			{"unknown alias", "wol_interface_unavailable", func(i *InterfaceInventory) { i.LocalIPv4 = append(i.LocalIPv4, "192.168.42.3") }}, {"missing alias", "wol_interface_unavailable", func(i *InterfaceInventory) { i.LocalIPv4 = nil }},
			{"invalid index", "wol_interface_unavailable", func(i *InterfaceInventory) { i.Addresses[0].Index = 0 }}, {"outside prefix", "wol_interface_unavailable", func(i *InterfaceInventory) { i.Addresses[0].SubnetCIDR = "10.0.0.0/24" }},
			{"unmasked prefix", "wol_interface_unavailable", func(i *InterfaceInventory) { i.Addresses[0].SubnetCIDR = "192.168.42.1/24" }}, {"mapped source", "wol_interface_unavailable", func(i *InterfaceInventory) { i.Addresses[0].SourceIPv4 = "::ffff:192.168.42.1" }},
			{"duplicate record", "wol_interface_unavailable", func(i *InterfaceInventory) { i.Addresses = append(i.Addresses, i.Addresses[0]); i.AddressCount++ }},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				inv := inventory(testAddress())
				tc.change(&inv)
				rows, err := EligibleInterfaces(inv, testPolicy())
				requireCode(t, err, tc.code)
				if rows != nil {
					t.Fatal("partial rows")
				}
				requireCode(t, ValidateTarget(testTarget(), inv, testPolicy()), tc.code)
			})
		}
		a := testAddress()
		b := a
		b.SourceIPv4 = "192.168.42.3"
		b.Name = "inconsistent"
		_, err := EligibleInterfaces(inventory(a, b), testPolicy())
		requireCode(t, err, "wol_interface_unavailable")
		b = a
		b.Index = 4
		_, err = EligibleInterfaces(inventory(a, b), testPolicy())
		requireCode(t, err, "wol_interface_unavailable")
	})
	t.Run("deterministic rows and cap", func(t *testing.T) {
		a := testAddress()
		b := a
		b.SourceIPv4 = "192.168.42.10"
		b.SubnetCIDR = "192.168.42.0/25"
		c := a
		c.Index = 2
		c.Name = "first"
		inv := inventory(b, a, c)
		rows, err := EligibleInterfaces(inv, testPolicy())
		requireCode(t, err, "")
		if len(rows) != 3 || rows[0].Index != 2 || rows[1].SourceIPv4 != a.SourceIPv4 || rows[2].SourceIPv4 != b.SourceIPv4 {
			t.Fatal(rows)
		}
		many := make([]InterfaceAddress, 65)
		for n := range many {
			many[n] = testAddress()
			many[n].SourceIPv4 = fmt.Sprintf("192.168.42.%d", n+1)
		}
		rows, err = EligibleInterfaces(inventory(many...), testPolicy())
		requireCode(t, err, "wol_interface_limit")
		if rows != nil {
			t.Fatal(rows)
		}
		rows, err = EligibleInterfaces(InterfaceInventory{}, testPolicy())
		requireCode(t, err, "")
		if rows == nil || len(rows) != 0 {
			t.Fatal(rows)
		}
		public := testAddress()
		public.SourceIPv4 = "8.8.8.8"
		public.SubnetCIDR = "8.8.8.0/24"
		rows, err = EligibleInterfaces(inventory(public), testPolicy())
		requireCode(t, err, "")
		if len(rows) != 0 {
			t.Fatal(rows)
		}
	})
	t.Run("canonical immutable target", func(t *testing.T) {
		for _, change := range []func(*Target){func(v *Target) { v.Config.MAC = "02-AB-CD-EF-12-34" }, func(v *Target) { v.InterfaceIndex = 0 }, func(v *Target) { v.InterfaceIndex = 2147483648 }, func(v *Target) { v.PayloadBytes = 101 }, func(v *Target) { v.Datagrams = 2 }} {
			v := testTarget()
			change(&v)
			requireCode(t, ValidateTarget(v, inventory(testAddress()), testPolicy()), "wol_invalid")
		}
	})
}

func TestDistinctAssignedPrefixesArePreservedAndExactlyBound(t *testing.T) {
	wide := testAddress()
	narrow := wide
	narrow.SubnetCIDR = "192.168.42.0/25"
	inv := inventory(narrow, wide)
	rows, err := EligibleInterfaces(inv, testPolicy())
	requireCode(t, err, "")
	if len(inv.LocalIPv4) != 1 || len(rows) != 2 || rows[0].SubnetCIDR != wide.SubnetCIDR || rows[1].SubnetCIDR != narrow.SubnetCIDR {
		t.Fatal("prefix/alias loss or wrong sorting", inv, rows)
	}
	target := testTarget()
	requireCode(t, ValidateTarget(target, inv, testPolicy()), "")
	target.Config.SubnetCIDR = narrow.SubnetCIDR
	requireCode(t, ValidateTarget(target, inv, testPolicy()), "")
	target.Config.SubnetCIDR = "192.168.42.0/26"
	requireCode(t, ValidateTarget(target, inv, testPolicy()), "wol_interface_changed")
	policy := testPolicy()
	policy.ManagementNetwork = netip.MustParsePrefix("192.168.42.128/25")
	rows, err = EligibleInterfaces(inv, policy)
	requireCode(t, err, "")
	if len(rows) != 1 || rows[0].SubnetCIDR != narrow.SubnetCIDR {
		t.Fatal(rows)
	}
	target.Config.SubnetCIDR = narrow.SubnetCIDR
	requireCode(t, ValidateTarget(target, inv, policy), "")
	target.Config.SubnetCIDR = wide.SubnetCIDR
	requireCode(t, ValidateTarget(target, inv, policy), "wol_network_blocked")
	for _, conflict := range []InterfaceAddress{wide, func() InterfaceAddress { v := narrow; v.Name = "different"; return v }(), func() InterfaceAddress { v := narrow; v.Up = false; return v }()} {
		_, err = EligibleInterfaces(inventory(wide, conflict), testPolicy())
		requireCode(t, err, "wol_interface_unavailable")
	}
}
