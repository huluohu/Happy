//go:build !linux && (!darwin || ios)

package core

import (
	"context"
	"testing"
)

// A platform without a native adapter must expose exactly unsupported, not invent capacity or
// turn lack of platform support into a generic observation failure.
func TestStorageCapacityUnsupportedPlatformContract(t *testing.T) {
	source := openStorageCapacitySource(t.TempDir())
	g := capacityMemoryGateway(source)
	defer g.Close()
	report, err := g.ReadStorageCapacity(context.Background(), owner)
	if err != nil || report.Status != "unsupported" || report.Reason != "platform_unsupported" ||
		report.Capacity != nil || report.Schema != 1 || report.Target != "management_data" ||
		report.SecurityAssessment != "not_performed" {
		t.Fatal(report, err)
	}
}
