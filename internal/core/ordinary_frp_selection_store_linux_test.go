//go:build linux

package core

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestOrdinaryFRPSelectionStoreInitialSaveReopenAndLostRecord(t *testing.T) {
	dir := localPrivateDir(t)
	open := func() (*OrdinaryFRPSelectionStore, []byte) {
		t.Helper()
		s, raw, err := OpenOrdinaryFRPSelectionStore(dir)
		if err != nil || s == nil {
			t.Fatal("ordinary selection private store unavailable", err)
		}
		t.Cleanup(func() { _ = s.Close() })
		return s, raw
	}
	s, initial := open()
	if initial != nil {
		t.Fatal("a new store is not an already saved empty selection")
	}
	body := []byte(`{"version":1,"rows":[]}`)
	if err := s.Save(body); err != nil {
		t.Fatal(err)
	}
	_, got := open()
	if !bytes.Equal(got, body) {
		t.Fatal("saved empty selection cannot fall back to initial grants")
	}
	if err := os.Remove(filepath.Join(dir, ordinaryFRPSelectionsFilename)); err != nil {
		t.Fatal(err)
	}
	if s, _, err := OpenOrdinaryFRPSelectionStore(dir); err == nil || s != nil {
		t.Fatal("missing previously published registry must not be treated as initial")
	}
}

func TestOrdinaryFRPSelectionStoreRejectsExternalReplacement(t *testing.T) {
	dir := localPrivateDir(t)
	s, _, err := OpenOrdinaryFRPSelectionStore(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	v := []byte(`{"version":1}`)
	if err := s.Save(v); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, ordinaryFRPSelectionsFilename)
	replaced := []byte(strings.Repeat("x", 40))
	if err := os.WriteFile(path, replaced, 0600); err != nil {
		t.Fatal(err)
	}
	if err := s.Save(v); err == nil {
		t.Fatal("overwrote intervening private state")
	}
	body, err := os.ReadFile(path)
	if err != nil || !bytes.Equal(body, replaced) {
		t.Fatal("intervening state changed")
	}
}
