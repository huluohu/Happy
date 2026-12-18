package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"time"

	"happy.local/happy/internal/core"
	"happy.local/happy/internal/identity"
	"happy.local/happy/internal/jsonbound"
)

const dockerPairRecoveryProjectCommand = "docker-pair-recovery-project-state"
const dockerPairRecoveryInputLimit = 20 << 20

func runDockerPairRecoveryProjection(args []string, input io.Reader, output io.Writer) error {
	refuse := errors.New("docker_pair_recovery_projection_refused")
	preflight := len(args) == 1 && args[0] == "--preflight"
	mountedImport := len(args) == 1 && args[0] == "--mounted-import-only"
	if len(args) != 0 && !preflight && !mountedImport {
		return refuse
	}
	payload, err := io.ReadAll(io.LimitReader(input, dockerPairRecoveryInputLimit+1))
	defer clear(payload)
	if err != nil || len(payload) > dockerPairRecoveryInputLimit || !jsonbound.ValidUnicodeEscapes(payload) {
		return refuse
	}
	var request struct {
		State        []byte `json:"state"`
		Marker       []byte `json:"marker"`
		Registration []byte `json:"registration"`
		Username     string `json:"username"`
		Password     string `json:"password"`
		TLS          []byte `json:"tls"`
		CA           []byte `json:"ca"`
		OldCert      []byte `json:"oldCert"`
		OldCA        []byte `json:"oldCA"`
		Policy       []byte `json:"policy"`
	}
	decoder := json.NewDecoder(bytes.NewReader(payload))
	decoder.DisallowUnknownFields()
	err = decoder.Decode(&request)
	defer clear(request.State)
	defer clear(request.TLS)
	var trailing any
	if err != nil || decoder.Decode(&trailing) != io.EOF || len(request.Username) > 48 || len(request.Password) > 1024 {
		return refuse
	}
	if _, err = identity.ParsePasswordPolicy(request.Policy); err != nil {
		return refuse
	}
	if err = core.VerifyDockerPairRecoveryTLS(request.TLS, request.CA, request.OldCert, request.OldCA, time.Now()); err != nil {
		return refuse
	}
	if preflight {
		if request.Username != "" || request.Password != "" ||
			core.CheckDockerPairRecoveryProfile(request.State, request.Marker, request.Registration) != nil {
			return refuse
		}
		if _, err = io.WriteString(output, "docker_pair_restore_profile_confirmed\n"); err != nil {
			return refuse
		}
		return nil
	}
	project := core.ProjectDockerPairRecovery
	if mountedImport {
		project = core.ProjectDockerMountedPairRecovery
	}
	state, err := project(request.State, request.Marker, request.Registration, request.Username, request.Password)
	if err != nil {
		return refuse
	}
	defer clear(state)
	if _, err := output.Write(state); err != nil {
		return refuse
	}
	return nil
}
