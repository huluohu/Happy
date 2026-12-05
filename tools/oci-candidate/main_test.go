package main

import (
	"archive/tar"
	"bytes"
	"github.com/google/go-containerregistry/pkg/v1/mutate"
	"github.com/google/go-containerregistry/pkg/v1/tarball"
	"os"
	"path/filepath"

	"github.com/google/go-containerregistry/pkg/v1/empty"
	"github.com/google/go-containerregistry/pkg/v1/validate"
	"testing"
	"time"
)

func TestCandidateRetainsNonRootRuntimeContract(t *testing.T) {
	img, e := configure(empty.Image, "0123456789012345678901234567890123456789")
	if e != nil {
		t.Fatal(e)
	}
	c, e := img.ConfigFile()
	if e != nil {
		t.Fatal(e)
	}
	if c.OS != "linux" || c.Architecture != "amd64" || c.Config.User != "10001:10001" || c.Config.WorkingDir != "/var/lib/happy" || c.Config.StopSignal != "SIGTERM" {
		t.Fatal("runtime identity lost")
	}
	if len(c.Config.Entrypoint) != 1 || c.Config.Entrypoint[0] != "/usr/local/bin/happy" || len(c.Config.Cmd) != 8 || c.Config.Cmd[5] != "0.0.0.0:16666" {
		t.Fatal("entrypoint differs")
	}
	h := c.Config.Healthcheck
	if h == nil || len(h.Test) != 3 || h.Test[0] != "CMD" || h.Test[2] != "-healthcheck" || h.Interval != 10*time.Second || h.Timeout != 3*time.Second || h.StartPeriod != 5*time.Second || h.Retries != 3 {
		t.Fatal("healthcheck lost")
	}
	if c.Config.Labels["io.happy.qualification"] != "unqualified-no-container-runtime" {
		t.Fatal("candidate confused with qualified delivery")
	}
	if e = validate.Image(img); e != nil {
		t.Fatal(e)
	}
}
func TestInvalidRevisionCannotLabelCandidate(t *testing.T) {
	for _, s := range []string{"", "latest", "../main", "a"} {
		if _, e := configure(empty.Image, s); e == nil {
			t.Fatal("invalid revision accepted")
		}
	}
}

func TestRealTarballLayerHasCanonicalManifest(t *testing.T) {
	var b bytes.Buffer
	w := tar.NewWriter(&b)
	if e := w.WriteHeader(&tar.Header{Name: "owned", Mode: 0644, Size: 4}); e != nil {
		t.Fatal(e)
	}
	w.Write([]byte("test"))
	w.Close()
	path := filepath.Join(t.TempDir(), "layer.tar")
	if e := os.WriteFile(path, b.Bytes(), 0600); e != nil {
		t.Fatal(e)
	}
	layer, e := tarball.LayerFromFile(path)
	if e != nil {
		t.Fatal(e)
	}
	img, e := mutate.AppendLayers(empty.Image, contentLayer{layer})
	if e != nil {
		t.Fatal(e)
	}
	if e = validate.Image(img); e != nil {
		t.Fatal(e)
	}
}
