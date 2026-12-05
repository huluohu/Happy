package dlnaservice

import (
	"encoding/json"
	"testing"
)

func TestClosedConfigRejectsAliasesDuplicatesAndNullMeaningChanges(t *testing.T) {
	for _, raw := range []string{`{"httplisten":"127.0.0.1:12345"}`, `{"HTTPListen":"127.0.0.1:12345","HTTPListen":"127.0.0.1:23456"}`, `{"HTTPListen":null}`, `{"Limits":{"MaxConcurrent":null}}`, `{"Network":{"InterfaceName":"lo","admin":true}}`} {
		var c Config
		if json.Unmarshal([]byte(raw), &c) == nil {
			t.Fatalf("invalid config accepted %s", raw)
		}
	}
}
