package core

import (
	"context"
	"encoding/json"
	"os"
	"strings"
	"testing"
)

func TestCloudflaredPublicWireGolden(t *testing.T) {
	values := map[string]any{}
	capture := func(g *Gateway, p Principal, name string) {
		s, e := g.CloudflaredStatus(p)
		if e != nil {
			t.Fatal(e)
		}
		values[name] = s
	}
	g, p, name := cloudflaredLiveFixtureStages(t, capture)
	reviewCloudflaredOwnedLauncher(t, g)
	d := CloudflaredDraft{Name: name, Version: g.state.Version, SourceService: g.state.Services[0].Name, TunnelID: cloudflaredSyntheticTunnel, Hostname: "fixture.example"}
	prep, e := g.PreviewCloudflaredPreparation(context.Background(), p, d)
	if e != nil {
		t.Fatal(e)
	}
	values["prepareReview"] = prep
	if _, e = g.ExecuteCloudflaredPreparation(context.Background(), p, prep.ID, "k-"+strings.Repeat("5", 32)); e != nil {
		t.Fatal(e)
	}
	prepareID := g.state.Cloudflared.Services[0].PlanID
	prepareReceipt, e := g.CloudflaredReceipt(p, prepareID)
	if e != nil {
		t.Fatal(e)
	}
	values["prepareReceipt"] = prepareReceipt
	start, e := g.PreviewCloudflaredLive(p, CloudflaredLiveDraft{Operation: cloudflaredStartOperation, Name: name, ConfigVersion: g.cloudflaredVersionLocked()})
	if e != nil {
		t.Fatal(e)
	}
	values["startReview"] = start
	if _, e = g.ExecuteCloudflaredLive(context.Background(), p, start.ID, "k-"+strings.Repeat("3", 32)); e != nil {
		t.Fatal(e)
	}
	receipt, e := g.CloudflaredLiveReceipt(p, start.ID)
	if e != nil {
		t.Fatal(e)
	}
	values["startReceipt"] = receipt
	capture(g, p, "ownedActive")
	stop, e := g.PreviewCloudflaredLive(p, CloudflaredLiveDraft{Operation: cloudflaredStopOperation, Name: name, ConfigVersion: g.cloudflaredVersionLocked()})
	if e != nil || stop.RunID != receipt.ID {
		t.Fatal("stop RunID", e)
	}
	values["stopReview"] = stop
	if _, e = g.ExecuteCloudflaredLive(context.Background(), p, stop.ID, "k-"+strings.Repeat("4", 32)); e != nil {
		t.Fatal(e)
	}
	stopped, e := g.CloudflaredLiveReceipt(p, stop.ID)
	if e != nil {
		t.Fatal(e)
	}
	values["stopReceipt"] = stopped
	raw, e := json.MarshalIndent(values, "", "  ")
	if e != nil {
		t.Fatal(e)
	}
	if output := os.Getenv("HAPPY_TEST_CLOUDFLARED_GOLDEN"); output != "" {
		if e = os.WriteFile(output, raw, 0600); e != nil {
			t.Fatal(e)
		}
	}
}
