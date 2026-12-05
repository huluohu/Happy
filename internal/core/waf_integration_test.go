package core

import (
	"os"
	"testing"
)

func TestWAFRecoveryInspectionRecognizesPersistedSchemaWithoutGrant(t *testing.T) {
	g, p, s, _ := wafGatewayFixture(t)
	wafApply(t, g, p, s, wafTestPolicy(), "inspection-approved-waf")
	raw, err := os.ReadFile(g.path)
	if err != nil {
		t.Fatal(err)
	}
	state, err := localDecodeState(raw)
	if err != nil || state.WAF == nil || state.Schema != wafFeatureSchema {
		t.Fatal("real WAF artifact invalid", err)
	}
	view := inspectRecoveryState(raw)
	if view.Format != "enrolled" || view.Schema != wafFeatureSchema || view.Services != 1 {
		t.Fatalf("valid persisted WAF artifact misclassified: %+v", view)
	}
}
