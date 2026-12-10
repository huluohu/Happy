package dlnaservice

import (
	"bytes"
	"context"
	"encoding/binary"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"testing"
	"time"
)

// This is an opt-in stock client test, not a dependency of Happy or its player.
func TestOwnedMP4TailIndexAndStockPlayerSeek(t *testing.T) {
	if os.Getenv("HAPPY_DLNA_MP4_WITNESS") != "1" {
		t.Skip("set HAPPY_DLNA_MP4_WITNESS=1 and provide stock FFmpeg with libx264")
	}
	ffmpeg, err := exec.LookPath("ffmpeg")
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
	defer cancel()
	path := filepath.Join(t.TempDir(), "owned-video.mp4")
	// MP4 muxing without faststart leaves the index after the media.
	mux := exec.CommandContext(ctx, ffmpeg, "-nostdin", "-hide_banner", "-loglevel", "error",
		"-f", "lavfi", "-i", "testsrc2=size=320x180:rate=15", "-t", "8",
		"-c:v", "libx264", "-threads", "1", "-preset", "ultrafast", "-g", "15", "-pix_fmt", "yuv420p", path)
	if out, err := mux.CombinedOutput(); err != nil {
		t.Fatalf("encode synthetic owned video: %v %s", err, out)
	}
	file, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var media, index int
	for offset := 0; offset+8 <= len(file); {
		size := int(binary.BigEndian.Uint32(file[offset:]))
		if size < 8 || size > len(file)-offset {
			t.Fatal("unexpected fixture atom size")
		}
		switch string(file[offset+4 : offset+8]) {
		case "mdat":
			media = offset + 8
		case "moov":
			index = offset
		}
		offset += size
	}
	if media == 0 || index-media < 128<<10 {
		t.Fatalf("fixture does not place the index well after media: mdat=%d moov=%d", media, index)
	}

	p, err := Import(ctx, DiskOptions{Directory: t.TempDir(), MaxBytes: 1 << 20}, "owned-tail-mp4",
		[]ImportResource{{ID: "movie", Title: "Owned tail-index MP4", MIME: "video/mp4", Reader: io.NopCloser(bytes.NewReader(file))}})
	if err != nil {
		t.Fatal(err)
	}
	defer p.Close()
	snap, err := p.Snapshot(ctx)
	if err != nil {
		t.Fatal(err)
	}
	digest, err := Digest(snap)
	if err != nil {
		t.Fatal(err)
	}
	s, err := Start(ctx, Config{DeviceID: "12345678-1234-1234-1234-123456789abc", FriendlyName: "Owned MP4",
		ApprovedShareID: snap.ApprovalID, ApprovedDigest: digest}, p)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close(context.Background())

	frame := func(from, at, protocols string) ([]byte, []byte) {
		t.Helper()
		cmd := exec.CommandContext(ctx, ffmpeg, "-nostdin", "-hide_banner", "-loglevel", "debug",
			"-protocol_whitelist", protocols, "-ss", at, "-i", from, "-map", "0:v:0", "-frames:v", "1",
			"-c:v", "rawvideo", "-pix_fmt", "yuv420p", "-threads", "1", "-f", "rawvideo", "pipe:1")
		var trace bytes.Buffer
		cmd.Stderr = &trace
		out, err := cmd.Output()
		if err != nil || len(out) != 320*180*3/2 {
			t.Fatalf("decode owned frame: bytes=%d err=%v\n%s", len(out), err, trace.Bytes())
		}
		return out, trace.Bytes()
	}
	early, _ := frame(path, "0", "file,pipe")
	late, _ := frame(path, "6.25", "file,pipe")
	got, trace := frame(s.Address()+"/media/movie", "6.25", "http,tcp,pipe")
	if bytes.Equal(early, late) || !bytes.Equal(got, late) {
		t.Fatal("stock player did not decode the expected distinct late frame")
	}
	ranges := regexp.MustCompile(`(?m)^Range: bytes=([0-9]+)-`).FindAllSubmatch(trace, -1)
	indexRead, laterSample := false, false
	var offsets []int
	for _, r := range ranges {
		n, err := strconv.Atoi(string(r[1]))
		if err != nil {
			t.Fatal(err)
		}
		offsets = append(offsets, n)
		if n == index {
			indexRead = true
		}
		if indexRead && n > media && n < index {
			laterSample = true
		}
	}
	if !indexRead || !laterSample {
		t.Fatalf("no natural tail-index then sample range; moov=%d ranges=%v\n%s", index, offsets, trace)
	}
	t.Logf("real H.264 MP4 length=%d tail index=%d natural request offsets=%v; exact late frame decoded", len(file), index, offsets)
}
