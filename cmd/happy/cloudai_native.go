package main

import (
	"flag"
	"runtime"
	"strconv"
	"strings"

	"happy.local/happy/internal/cloudinference"
	"happy.local/happy/internal/core"
)

type nativeCloudInference struct {
	provider, model, credential localAIPathFlag
}

func registerCloudInferenceFlags(fs *flag.FlagSet) *nativeCloudInference {
	c := &nativeCloudInference{}
	fs.Var(&c.provider, "cloud-ai-provider", "explicit native cloud text inference provider: openai; default off")
	fs.Var(&c.model, "cloud-ai-model", "approved exact model snapshot; required with cloud provider")
	fs.Var(&c.credential, "cloud-ai-credential-fd", "explicit inherited owner-private descriptor; never enter a key as an argument")
	return c
}
func cloudInferenceRequested(argv []string) bool {
	for _, arg := range argv {
		name := strings.TrimLeft(strings.SplitN(arg, "=", 2)[0], "-")
		if strings.HasPrefix(arg, "-") && (name == "cloud-ai-provider" || name == "cloud-ai-model" || name == "cloud-ai-credential-fd") {
			return true
		}
	}
	return false
}
func (c *nativeCloudInference) nativeFD(fs *flag.FlagSet, listen string) (int, bool) {
	if runtime.GOOS != "linux" || !validManagementAddress(listen) || fs.NArg() != 0 ||
		c.provider.count != 1 || c.provider.value != "openai" || c.model.count != 1 || c.model.value != cloudinference.Model ||
		c.credential.count != 1 {
		return 0, false
	}
	fd, err := strconv.Atoi(c.credential.value)
	if err != nil || fd < 3 || fd > 1<<20 || strconv.Itoa(fd) != c.credential.value {
		return 0, false
	}
	conflict := false
	fs.Visit(func(f *flag.Flag) {
		if strings.HasPrefix(f.Name, "local-ai-") {
			conflict = true
		}
		switch f.Name {
		case "container-bind", "container-management-network", "healthcheck", "identity-action", "identity-input", "recovery-inspect", "mcp-stdio", "mcp-credential-fd", "mcp-credential-file", "acme-prepare-input":
			conflict = true
		}
	})
	return fd, !conflict
}

// Claim the configured descriptor before opening any application listener or
// store. Missing/invalid opt-in does not stop normal management.
func (c *nativeCloudInference) prepare(fs *flag.FlagSet, listen string) *cloudinference.Provider {
	fd, ok := c.nativeFD(fs, listen)
	if !ok {
		return nil
	}
	p, _ := cloudinference.OpenFromFD(fd)
	return p
}

func installPreparedCloudInference(g *core.Gateway, p *cloudinference.Provider) {
	if p == nil {
		return
	}
	if g.AuthenticationMode() != "local-account" || g.InstallCloudInference(p) != nil {
		p.Close()
	}
}
