package core

import (
	"encoding/json"
	"happy.local/happy/internal/ftpservice"
	"net/netip"
	"strings"
	"testing"
)

func TestFTPRecordRejectsUnknownNestedLimits(t *testing.T) {
	config, e := ftpservice.ResolveConfig(ftpservice.Config{ControlListen: "127.0.0.1:23231", PassiveFirst: 23232, PassiveLast: 23232, ServiceID: "ftp-fixture", AllowedClients: []netip.Prefix{netip.MustParsePrefix("127.0.0.1/32")}})
	if e != nil {
		t.Fatal(e)
	}
	r := FTPRecord{Config: config, Limits: ftpLimits(), Subjects: []FTPSubject{}}
	raw, _ := json.Marshal(r)
	var decoded FTPRecord
	if e = json.Unmarshal(raw, &decoded); e != nil {
		t.Fatal("valid record shape rejected", e)
	}
	bad := strings.Replace(string(raw), `"limits":{`, `"limits":{"unapprovedBudget":1,`, 1)
	if e = json.Unmarshal([]byte(bad), &decoded); e == nil {
		t.Fatal("unknown nested budget silently discarded")
	}
}
