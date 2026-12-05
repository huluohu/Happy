package native

import (
	"context"
	"errors"
	"os"
	"path"
	"strings"
	"testing"
)

func TestTask6CandidateReuseCleansOnlySuccessfulOwnedArchive(t *testing.T) {
	for _, mode := range []string{"success", "reuse-failure", "remove-failure", "sync-uncertain"} {
		t.Run(mode, func(t *testing.T) {
			h, bundle, original, proof := abortedCandidate(t)
			control := ProductionPaths().Control
			stale := path.Join(control, ".archive-preexisting-failure")
			putTest(t, h.fs, stale, []byte("prior failure evidence"), 0600)
			proofPath := path.Join(control, proof)
			beforeProof, err := readBounded(h.fs, proofPath, 4<<20)
			if err != nil {
				t.Fatal(err)
			}
			originalPath := path.Join(control, "transactions", original+".json")
			beforeOriginal, err := readBounded(h.fs, originalPath, 64<<10)
			if err != nil {
				t.Fatal(err)
			}
			var copied string
			h.fs.mutate = func(event string) {
				if strings.HasPrefix(event, "create:"+control+"/.archive-") {
					copied = strings.TrimPrefix(event, "create:")
				}
				if mode == "sync-uncertain" && event == "remove:"+copied && copied != "" {
					h.fs.fail, h.fs.failPath = "dirsync", control
				}
			}
			switch mode {
			case "reuse-failure":
				h.fs.fail, h.fs.failPath = "filesync", proof
			case "remove-failure":
				h.fs.fail, h.fs.failPath = "remove", ".archive-"
			}
			out, err := Upgrade(context.Background(), h, bundle)
			if copied == "" {
				t.Fatal("no private copy was exercised")
			}
			_, copyErr := h.fs.Stat(copied)
			switch mode {
			case "success":
				if err != nil || out.Status != "installed_stopped" {
					t.Fatal(out, err)
				}
				if !errors.Is(copyErr, os.ErrNotExist) {
					t.Fatal("successful reuse leaked this call's private archive", copyErr)
				}
			case "reuse-failure", "remove-failure":
				if err == nil || copyErr != nil {
					t.Fatal("failure debris was not retained", out, err, copyErr)
				}
			case "sync-uncertain":
				if !errors.Is(err, ErrOutcomeUnknown) || !errors.Is(copyErr, os.ErrNotExist) {
					t.Fatal("cleanup sync uncertainty lost", out, err, copyErr)
				}
			}
			h.fs.fail = ""
			h.fs.mutate = nil
			if _, e := h.fs.Stat(stale); e != nil {
				t.Fatal("prior failure copy removed", e)
			}
			afterProof, e := readBounded(h.fs, proofPath, 4<<20)
			if e != nil || string(afterProof) != string(beforeProof) {
				t.Fatal("publication proof changed", e)
			}
			afterOriginal, e := readBounded(h.fs, originalPath, 64<<10)
			if e != nil || string(afterOriginal) != string(beforeOriginal) {
				t.Fatal("original transaction changed", e)
			}
		})
	}
}
