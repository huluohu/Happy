package main

import "testing"

func TestBaiduSelectedLifecycleCommandsAreExplicitAndClosed(t *testing.T) {
	for _, args := range [][]string{
		{"select-baidu-readonly"},
		{"disable-baidu-readonly"},
		{"start-baidu-managed"},
		{"stop-baidu-managed"},
		{"reconcile-baidu-readonly", "--transaction", "owned-tx", "--action", "check"},
		{"reconcile-baidu-readonly", "--transaction", "owned-tx", "--action", "rollback"},
	} {
		if _, e := parseCommand(args); e != nil {
			t.Fatalf("%v: %v", args, e)
		}
	}
	for _, args := range [][]string{
		{"select-baidu-readonly", "--profile", "/replacement"},
		{"start-baidu-managed", "--enable-at-boot"},
		{"stop-baidu-managed", "--pid", "999"},
		{"reconcile-baidu-readonly", "--transaction", "../other", "--action", "check"},
		{"reconcile-baidu-readonly", "--transaction", "owned-tx", "--action", "start"},
		{"reconcile-baidu-readonly", "--transaction", "owned-tx", "--action", "check", "--action", "rollback"},
	} {
		if _, e := parseCommand(args); e == nil {
			t.Fatalf("unsafe CLI accepted: %v", args)
		}
	}
}
