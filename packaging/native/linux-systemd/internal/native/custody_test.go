package native

import (
	"context"
	"errors"
	"testing"
)

func goodOwner() Owner { return Owner{"happy", 1001, 1001} }
func goodAccount() AccountObservation {
	return AccountObservation{Name: "happy", UID: 1001, GID: 1001, Local: true, Persistent: true, NonLogin: true, UniqueUID: true, SupplementaryGroups: []uint32{}}
}
func TestPreexistingPathsNeverAdopted(t *testing.T) {
	if err := validateAdoption(NewInstall, false, []bool{false, false, false, false}); err != nil {
		t.Fatalf("new resources: %v", err)
	}
	for _, paths := range [][]bool{{true, false, false, false}, {false, true, false, false}, {false, false, true, false}, {false, false, false, true}, {true, true, true, true}} {
		if validateAdoption(NewInstall, false, paths) == nil {
			t.Fatal("adopted unknown path")
		}
	}
	if validateAdoption(ExistingInstall, false, []bool{true, true}) == nil {
		t.Fatal("orphan control root adopted")
	}
	if err := validateAccount(goodOwner(), goodAccount()); err != nil {
		t.Fatal(err)
	}
	for _, edit := range []func(*AccountObservation){func(a *AccountObservation) { a.UID = 1002 }, func(a *AccountObservation) { a.GID = 0 }, func(a *AccountObservation) { a.NonLogin = false }, func(a *AccountObservation) { a.UniqueUID = false }, func(a *AccountObservation) { a.Local = false }, func(a *AccountObservation) { a.Persistent = false }, func(a *AccountObservation) { a.SupplementaryGroups = []uint32{10} }} {
		a := goodAccount()
		edit(&a)
		if validateAccount(goodOwner(), a) == nil {
			t.Fatal("unsafe/recycled account accepted")
		}
	}
}
func TestCustodyRejectsReplacement(t *testing.T) {
	base := ObjectIdentity{Device: 8, Inode: 2, UID: 1001, GID: 1001, Mode: 0600, Kind: "file", Links: 1, Size: 10}
	if err := validateObject(base, 1001, 1001, 0600, "file", 8, false); err != nil {
		t.Fatal(err)
	}
	for name, edit := range map[string]func(*ObjectIdentity){"symlink": func(o *ObjectIdentity) { o.Kind = "symlink" }, "hardlink": func(o *ObjectIdentity) { o.Links = 2 }, "fifo": func(o *ObjectIdentity) { o.Kind = "fifo" }, "mode": func(o *ObjectIdentity) { o.Mode = 0660 }, "owner": func(o *ObjectIdentity) { o.UID = 0 }, "mount": func(o *ObjectIdentity) { o.Device = 9 }, "special": func(o *ObjectIdentity) { o.Mode = 04600 }} {
		t.Run(name, func(t *testing.T) {
			o := base
			edit(&o)
			if validateObject(o, 1001, 1001, 0600, "file", 8, false) == nil {
				t.Fatal("unsafe object accepted")
			}
		})
	}
	if validateObject(base, 1001, 1001, 0600, "file", 8, true) == nil {
		t.Fatal("ACL accepted")
	}
}
func TestProductLockNeverCreatedByRoot(t *testing.T) {
	o := ObjectIdentity{Device: 8, Inode: 2, UID: 1001, GID: 1001, Mode: 0600, Kind: "file", Links: 1}
	if err := validateExistingLock(o, goodOwner(), 8); err != nil {
		t.Fatal(err)
	}
	o.UID = 0
	if validateExistingLock(o, goodOwner(), 8) == nil {
		t.Fatal("root-owned lock accepted")
	}
}

func TestPreexistingLocalAccountParsing(t *testing.T) {
	passwd := []byte("root:x:0:0:root:/root:/bin/sh\nhappy:x:1001:1001::/nonexistent:/usr/sbin/nologin\n")
	group := []byte("root:x:0:\nhappy:x:1001:\n")
	nss := []byte("passwd: files\ngroup: files\n")
	if _, e := parseLocalAccount(goodOwner(), passwd, group, nss); e != nil {
		t.Fatalf("dedicated local identity: %v", e)
	}
	for _, tc := range []struct{ p, g, n string }{
		{string(passwd) + "recycled:x:1001:1001::/:/bin/false\n", string(group), string(nss)},
		{string(passwd), string(group) + "sudo:x:27:happy\n", string(nss)},
		{string(passwd), string(group), "passwd: files systemd\ngroup: files\n"},
		{"happy:x:1001:1001::/:/bin/bash\n", string(group), string(nss)},
	} {
		if _, e := parseLocalAccount(goodOwner(), []byte(tc.p), []byte(tc.g), []byte(tc.n)); e == nil {
			t.Fatal("unsafe account database accepted")
		}
	}
}

func TestProductLockInspectorCredentialContract(t *testing.T) {
	h := &FakeHost{}
	if _, e := h.InspectAsService(context.Background(), Release{}, goodOwner()); !errors.Is(e, ErrUnavailable) {
		t.Fatalf("native transport must remain unavailable: %v", e)
	}
	if h.inspector.UID != 1001 || h.inspector.GID != 1001 || len(h.inspector.Groups) != 0 {
		t.Fatalf("wrong credential plan: %+v", h.inspector)
	}
	h.inspector = serviceCredentials{}
	if _, e := h.InspectAsService(context.Background(), Release{}, Owner{Name: "root", UID: 0, GID: 0}); e == nil || errors.Is(e, ErrUnavailable) {
		t.Fatalf("root inspection not explicitly rejected: %v", e)
	}
	if h.inspector.UID != 0 || h.inspector.GID != 0 {
		t.Fatal("rejected call recorded an execution")
	}
}

func TestPreexistingPrimaryGroupMustBeDedicated(t *testing.T) {
	passwd := "root:x:0:0:root:/root:/bin/sh\nhappy:x:1001:1001::/nonexistent:/usr/sbin/nologin\n"
	nss := []byte("passwd: files\ngroup: files\n")
	for _, members := range []string{"", "happy"} {
		if _, e := parseLocalAccount(goodOwner(), []byte(passwd), []byte("root:x:0:\nhappy:x:1001:"+members+"\n"), nss); e != nil {
			t.Fatalf("genuinely dedicated account: %v", e)
		}
	}
	for name, tc := range map[string]struct{ passwd, group string }{
		"foreign-primary-GID": {passwd + "other:x:1002:1001::/:/bin/false\n", "happy:x:1001:\n"},
		"foreign-member":      {passwd, "happy:x:1001:other\n"},
		"mixed-members":       {passwd, "happy:x:1001:happy,other\n"},
	} {
		t.Run(name, func(t *testing.T) {
			if _, e := parseLocalAccount(goodOwner(), []byte(tc.passwd), []byte(tc.group), nss); e == nil {
				t.Fatal("shared primary group accepted")
			}
		})
	}
}
func TestPreexistingNSSInitgroupsMustStayLocal(t *testing.T) {
	passwd := []byte("happy:x:1001:1001::/nonexistent:/usr/sbin/nologin\n")
	group := []byte("happy:x:1001:\n")
	base := "passwd: files\ngroup: files\n"
	for _, suffix := range []string{"", "initgroups: files\n", "initgroups : files # local only\n"} {
		if _, e := parseLocalAccount(goodOwner(), passwd, group, []byte(base+suffix)); e != nil {
			t.Fatalf("local initgroups default: %v", e)
		}
	}
	for name, suffix := range map[string]string{"sss": "initgroups: sss\n", "ldap": "initgroups: files ldap\n", "empty": "initgroups:\n", "duplicate": "initgroups: files\ninitgroups: files\n", "duplicate-foreign": "initgroups: files\ninitgroups: sss\n", "space-foreign": "initgroups : sss\n", "actions": "initgroups: files [SUCCESS=continue]\n"} {
		t.Run(name, func(t *testing.T) {
			if _, e := parseLocalAccount(goodOwner(), passwd, group, []byte(base+suffix)); e == nil {
				t.Fatal("unsupported initgroups configuration accepted")
			}
		})
	}
}
