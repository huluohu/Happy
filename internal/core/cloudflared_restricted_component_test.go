package core

import (
	"context"
	"os"
	"testing"
)

func TestCloudflaredModifiedPrivateNativeAdmission(t *testing.T) {
	path := os.Getenv("HAPPY_TEST_RESTRICTED_CLOUDFLARED_BINARY")
	if path == "" {
		t.Skip("explicit modified fixture absent")
	}
	t.Setenv("HAPPY_TEST_CLOUDFLARED_BINARY", path)
	private := cloudflaredPrivateFixture(t)
	c, e := OpenRestrictedCloudflaredComponent(context.Background(), private)
	if e != nil {
		t.Fatal(e)
	}
	defer c.Close(context.Background())
	if !c.Metadata().Modified || c.Metadata().LiveQualified {
		t.Fatal("modified candidate mislabeled")
	}
	if official, e := OpenCloudflaredComponent(context.Background(), private); e == nil {
		official.Close(context.Background())
		t.Fatal("official constructor accepted modified")
	}
}
