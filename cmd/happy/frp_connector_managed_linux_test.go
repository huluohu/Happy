//go:build linux

package main

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"happy.local/happy/internal/server"
)

func TestManagedFRPConnectorIsIndependentAndCannotForwardManagement(t *testing.T) {
	data := t.TempDir()
	binary := "/root-owned/frpc"
	digest := strings.Repeat("a", 64)
	connector, e := openManagedFRPConnector(context.Background(), data, binary, digest, 16666)
	if e != nil {
		t.Fatal(e)
	}
	defer connector.Close()
	visitor, e := openManagedFRPVisitor(context.Background(), data, binary, digest, 16666)
	if e != nil {
		t.Fatal(e)
	}
	defer visitor.Close()
	p := server.FRPVisitorProfile{RelayIP: "10.10.10.7", RelayPort: 17441, TargetPort: 17443, Token: strings.Repeat("b", 64), VisitorSecret: strings.Repeat("c", 64)}
	peer, err := parseFRPPeer(connector.args(p, "/profile"))
	if err != nil || peer.role != "connector" || peer.target != 17443 || peer.visitor != 0 {
		t.Fatalf("wrong role: %+v %v", peer, err)
	}
	if connector.validate(p, false) != nil || visitor.validate(p, false) == nil {
		t.Fatal("role profile not independently scoped")
	}
	bad := p
	bad.TargetPort = 16666
	if connector.validate(bad, false) == nil {
		t.Fatal("connector could forward management")
	}
	if e = connector.persist(p); e != nil {
		t.Fatal(e)
	}
	if _, e = os.Stat(filepath.Join(data, managedFRPVisitorFile)); !os.IsNotExist(e) {
		t.Fatal("connector modified visitor profile")
	}
	reopened, e := openManagedFRPConnector(context.Background(), data, binary, digest, 16666)
	if e != nil {
		t.Fatal(e)
	}
	defer reopened.Close()
	if view := reopened.View(); view.State != "stopped" || view.TargetPort != 17443 || view.VisitorPort != 0 {
		t.Fatalf("unexpected durable view: %+v", view)
	}
}
