package main

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"strings"
	"testing"

	fb "happy.local/happy/internal/filebrowser"
)

func TestColdMountedCatalogOnlyAcceptsCanonicalStdin(t *testing.T) {
	want := fb.FolderBinding{Store: "fs-" + strings.Repeat("1", 32), Owner: strings.Repeat("2", 64), Epoch: strings.Repeat("3", 64), LargeMediaProfile: fb.MountedFolderMediaProfile}
	manifest, _ := json.Marshal(want)
	wire, err := fb.InitialFolderMedia(want)
	if err != nil {
		t.Fatal(err)
	}
	encode := func(binding, raw []byte) *bytes.Reader {
		var data bytes.Buffer
		_ = binary.Write(&data, binary.BigEndian, uint32(len(binding)))
		_, _ = data.Write(binding)
		_, _ = data.Write(raw)
		return bytes.NewReader(data.Bytes())
	}
	var out bytes.Buffer
	if err := runMountedCatalogCheck([]string{"--state=/unsupported"}, nil, &out); err == nil || out.Len() != 0 {
		t.Fatal("read-only subprocess admitted arguments")
	}
	if err = runMountedCatalogCheck(nil, encode(manifest, wire), &out); err != nil || out.String() != "{\"version\":1,\"blobs\":[]}\n" {
		t.Fatalf("positive catalog: %q %v", out.String(), err)
	}
	for _, input := range []*bytes.Reader{
		encode(append(bytes.Clone(manifest), ' '), wire),
		encode(manifest, append(bytes.Clone(wire), ' ')),
		encode(manifest, nil),
		encode(nil, wire),
	} {
		out.Reset()
		if err := runMountedCatalogCheck(nil, input, &out); err == nil || out.Len() != 0 {
			t.Fatalf("unsafe malformed catalog: %q %v", out.String(), err)
		}
	}
}
