// Local-only candidate assembly. No registry push, daemon, namespace or execution API.
package main

import (
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"github.com/google/go-containerregistry/pkg/name"
	v1 "github.com/google/go-containerregistry/pkg/v1"
	"github.com/google/go-containerregistry/pkg/v1/mutate"
	"github.com/google/go-containerregistry/pkg/v1/tarball"
	"github.com/google/go-containerregistry/pkg/v1/validate"
	"os"
	"path/filepath"
	"regexp"
	"time"
)

// contentLayer exposes only the OCI content interface. The SDK tarball
// descriptor includes an empty annotations map that its strict validator
// distinguishes from the omitted JSON field; no content checks are disabled.
type contentLayer struct{ v1.Layer }

func configure(img v1.Image, revision string) (v1.Image, error) {
	if !regexp.MustCompile(`^[a-f0-9]{40}$`).MatchString(revision) {
		return nil, errors.New("exact source revision required")
	}
	c, e := img.ConfigFile()
	if e != nil {
		return nil, e
	}
	c.OS = "linux"
	c.Architecture = "amd64"
	c.Config.User = "10001:10001"
	c.Config.WorkingDir = "/var/lib/happy"
	c.Config.StopSignal = "SIGTERM"
	c.Config.Entrypoint = []string{"/usr/local/bin/happy"}
	c.Config.Cmd = []string{"-data", "/var/lib/happy", "-listen", "127.0.0.1:16666", "-container-bind", "0.0.0.0:16666", "-password-policy", "/var/lib/happy/password-policy.json"}
	c.Config.Healthcheck = &v1.HealthConfig{Test: []string{"CMD", "/usr/local/bin/happy", "-healthcheck"}, Interval: 10 * time.Second, Timeout: 3 * time.Second, StartPeriod: 5 * time.Second, Retries: 3}
	c.Config.ExposedPorts = map[string]struct{}{"16666/tcp": {}}
	c.Config.Labels = map[string]string{"org.opencontainers.image.revision": revision, "org.opencontainers.image.source": "https://github.com/huluohu/Happy", "io.happy.qualification": "unqualified-no-container-runtime", "io.happy.build-method": "daemonless-local-archive-not-Dockerfile-stage-execution"}
	c.Config.OnBuild = nil
	c.Config.Volumes = nil
	return mutate.ConfigFile(img, c)
}
func run() error {
	base := flag.String("base", "", "local pinned base archive")
	layerPath := flag.String("layer", "", "local generated filesystem tar")
	out := flag.String("out", "", "new candidate archive")
	revision := flag.String("revision", "", "exact source commit")
	flag.Parse()
	if *base == "" || *layerPath == "" || *out == "" {
		return errors.New("base/layer/out required")
	}
	img, e := tarball.ImageFromPath(*base, nil)
	if e != nil {
		return e
	}
	if e = validatePinnedBase(img); e != nil {
		return e
	}
	if e = validateRuntimeLayer(*layerPath, filepath.Join(filepath.Dir(*layerPath), "runtime-file-manifest.json"), *revision); e != nil {
		return e
	}
	layer, e := tarball.LayerFromFile(*layerPath)
	if e != nil {
		return e
	}
	img, e = mutate.AppendLayers(img, contentLayer{layer})
	if e != nil {
		return e
	}
	img, e = configure(img, *revision)
	if e != nil {
		return e
	}
	if e = validate.Image(img); e != nil {
		return e
	}
	tag, e := name.NewTag("happy-unqualified:" + (*revision)[:7] + "-amd64")
	if e != nil {
		return e
	}
	f, e := os.OpenFile(*out, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if e != nil {
		return e
	}
	if e = tarball.Write(tag, img, f); e != nil {
		f.Close()
		return e
	}
	if e = f.Sync(); e != nil {
		f.Close()
		return e
	}
	if e = f.Close(); e != nil {
		return e
	}
	restored, e := tarball.ImageFromPath(*out, &tag)
	if e != nil {
		return e
	}
	if e = validate.Image(restored); e != nil {
		return e
	}
	digest, e := restored.Digest()
	if e != nil {
		return e
	}
	cfg, e := restored.ConfigName()
	if e != nil {
		return e
	}
	result := map[string]any{"archive": *out, "tag": tag.Name(), "manifest_digest": digest.String(), "config_digest": cfg.String(), "source_revision": *revision, "container_runtime_tested": false}
	b, _ := json.Marshal(result)
	fmt.Println(string(b))
	return nil
}
func main() {
	if e := run(); e != nil {
		fmt.Fprintln(os.Stderr, e)
		os.Exit(1)
	}
}
