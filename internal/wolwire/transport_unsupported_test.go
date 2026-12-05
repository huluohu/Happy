//go:build !darwin && !linux

package wolwire

import (
	"context"
	"reflect"
	"testing"
)

func TestUnsupportedAdapterFailsClosed(t *testing.T) {
	adapter := NewSystemAdapter()
	inventory, err := adapter.Interfaces()
	requireCode(t, err, "wol_platform_unsupported")
	if !reflect.DeepEqual(inventory, InterfaceInventory{}) {
		t.Fatal("partial inventory")
	}
	packet, _ := MagicPacket(testConfig().MAC)
	sender, err := adapter.Prepare(context.Background(), testTarget(), packet)
	requireCode(t, err, "wol_platform_unsupported")
	if sender != nil {
		t.Fatal("unsupported sender")
	}
	packet[0] = 0
	sender, err = adapter.Prepare(context.Background(), testTarget(), packet)
	requireCode(t, err, "wol_invalid")
	if sender != nil {
		t.Fatal("invalid sender")
	}
}
