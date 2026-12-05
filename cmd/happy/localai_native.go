package main

import (
	"errors"
	"flag"

	"happy.local/happy/internal/localai"
	"net"
	"path/filepath"
	"strconv"
	"strings"
)

type localAIPathFlag struct {
	value string
	count int
}

func (f *localAIPathFlag) String() string         { return "" }
func (f *localAIPathFlag) Set(value string) error { f.value = value; f.count++; return nil }

func localAIRequested(args []string) bool {
	for _, arg := range args {
		for _, name := range []string{"local-ai-engine", "local-ai-model", "local-ai-response-profile", "local-ai-endpoint-port", "local-ai-endpoint-model"} {
			if arg == "-"+name || arg == "--"+name || strings.HasPrefix(arg, "-"+name+"=") || strings.HasPrefix(arg, "--"+name+"=") {
				return true
			}
		}
	}
	return false
}

func admitLocalAI(fs *flag.FlagSet, engine, model *localAIPathFlag, listen string, requested bool) (bool, error) {
	if !requested && engine.count == 0 && model.count == 0 {
		return false, nil
	}
	conflict := fs.NArg() != 0
	endpointPort := localAIOption(fs, "local-ai-endpoint-port")
	endpointModel := localAIOption(fs, "local-ai-endpoint-model")
	if endpointPort.count != 0 || endpointModel.count != 0 {
		port, err := strconv.Atoi(endpointPort.value)
		conflict = conflict || engine.count != 0 || model.count != 0 ||
			endpointPort.count != 1 || endpointModel.count != 1 || err != nil ||
			port < 1024 || port > 65535 || strconv.Itoa(port) != endpointPort.value ||
			!localai.ValidLoopbackModel(endpointModel.value)
	} else {
		conflict = conflict || engine.count != 1 || model.count != 1
		for _, value := range []string{engine.value, model.value} {
			if value == "" || len(value) > 4096 || !filepath.IsAbs(value) || filepath.Clean(value) != value || strings.ContainsAny(value, "\x00\r\n") {
				conflict = true
			}
		}
	}
	host, port, err := net.SplitHostPort(listen)
	n, numberErr := strconv.Atoi(port)
	if err != nil || numberErr != nil || host != "127.0.0.1" || n < 1024 || n > 65535 || strconv.Itoa(n) != port || endpointPort.value == port {
		conflict = true
	}
	fs.Visit(func(f *flag.Flag) {
		switch f.Name {
		case "local-ai-response-profile":
			profile, ok := f.Value.(*localAIPathFlag)
			conflict = conflict || !ok || profile.count != 1 || (profile.value != "standard" && profile.value != "brief")
		case "healthcheck", "management-ca", "identity-action", "identity-input", "recovery-inspect", "acme-prepare-input", "mcp-stdio", "mcp-credential-file", "mcp-credential-fd", "container-bind", "container-management-network":
			conflict = true
		}
	})
	if conflict {
		return false, errors.New("localai_startup_conflict")
	}
	return true, nil
}

func localAIOption(fs *flag.FlagSet, name string) localAIPathFlag {
	if f := fs.Lookup(name); f != nil {
		if v, ok := f.Value.(*localAIPathFlag); ok {
			return *v
		}
	}
	return localAIPathFlag{}
}
