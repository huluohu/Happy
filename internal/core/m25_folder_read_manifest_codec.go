package core

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
)

// A deliberately unregistered outer fixture schema. Its codec is not wired
// into diskState, Gateway, startup, or even the default recovery inspector.
type folderMainPrepareProof struct {
	Schema  int                     `json:"schema"`
	Base    json.RawMessage         `json:"base"`
	Plan    initialFolderGuardPlan  `json:"approvedPlan"`
	Job     initialFolderGuardJob   `json:"admittedJob"`
	Guard   initialFolderGuard      `json:"guard"`
	Consent *folderMainConsentProof `json:"consent,omitempty"`
}

type folderMainConsentProof struct {
	Acknowledgement initialFolderOwnerAcknowledgement `json:"acknowledgement"`
	ReviewDigest    string                            `json:"reviewDigest"`
	Subject         [32]byte                          `json:"subject"`
}

const folderMainProofSchema = 37

func observeFolderMainPreparation(raw []byte) (folderMainPrepareProof, error) {
	refuse := func() (folderMainPrepareProof, error) {
		return folderMainPrepareProof{}, fail("files_storage_unavailable")
	}
	if len(raw) == 0 || len(raw) > stateMaxBytes {
		return refuse()
	}
	var env folderMainPrepareProof
	if e := json.Unmarshal(raw, &env); e != nil || env.Schema != folderMainProofSchema ||
		env.Job.Status != "running" {
		return refuse()
	}
	canonical, e := json.Marshal(env)
	if e != nil || !bytes.Equal(canonical, raw) {
		return refuse()
	}
	state, e := localDecodeState(env.Base)
	if e != nil || state.Identity == nil || state.WriteBlocked || state.PrivateFiles != nil {
		return refuse()
	}
	// This is a historical observation only. Use the original admitted-at
	// context, never grant authority from it or retry an incomplete prepare.
	expect, e := deriveInitialFolderGuard(*state.Identity, state.Version, env.Plan, []initialFolderGuardJob{env.Job}, env.Job.AdmittedAt)
	if e != nil || expect.Phase != "initializing" || expect != env.Guard {
		return refuse()
	}
	if c := env.Consent; c != nil && (!c.Acknowledgement.complete() || c.Subject != sha256.Sum256(env.Base) ||
		c.ReviewDigest != hashInitialFolderOwnerReview(env.Plan, c.Acknowledgement, c.Subject)) {
		return refuse()
	}
	return env, nil
}

const folderCompletionStamp = "2006-01-02T15:04:05.000000000Z"

type folderTerminalReceiptProof struct {
	Job, Plan, PlanDigest, Predecessor, Fingerprint, Finished, Status string
}

type folderMainTerminalProof struct {
	Schema  int                        `json:"schema"`
	Prepare json.RawMessage            `json:"prepare"`
	Receipt folderTerminalReceiptProof `json:"terminalReceipt"`
}

func folderTerminalProofEnvelope(prep []byte, p folderMainPrepareProof, stamp string) folderMainTerminalProof {
	h := sha256.Sum256(prep)
	return folderMainTerminalProof{folderMainProofSchema, prep, folderTerminalReceiptProof{
		p.Job.ID, p.Job.PlanID, p.Job.PlanDigest, hex.EncodeToString(h[:]), p.Plan.ExpectedMedia, stamp, "succeeded",
	}}
}
