package core

import (
	"fmt"
	"happy.local/happy/internal/localai"
	"io"
	"time"
)

type LocalAIDraft struct {
	Question     string   `json:"question"`
	ServiceNames []string `json:"serviceNames"`
}

func (LocalAIDraft) Format(s fmt.State, _ rune) { io.WriteString(s, "[private local AI draft]") }

type LocalAIEvidence struct {
	Name  string `json:"name"`
	State string `json:"state"`
}
type LocalAIBudget struct {
	MaxConcurrent int       `json:"maxConcurrent"`
	WindowSeconds int       `json:"windowSeconds"`
	MaxRequests   int       `json:"maxRequests"`
	Remaining     int       `json:"remaining"`
	RetryAt       time.Time `json:"retryAt"`
}
type LocalAICapability struct {
	Available       bool                `json:"available"`
	Model           *localai.Descriptor `json:"model"`
	Budget          LocalAIBudget       `json:"budget"`
	WritesAvailable bool                `json:"writesAvailable"`
	CloudSending    bool                `json:"cloudSending"`
}
type LocalAIReview struct {
	ID              string            `json:"id"`
	ModelID         string            `json:"modelId"`
	Version         uint64            `json:"version"`
	IdentityVersion uint64            `json:"identityVersion"`
	Question        string            `json:"question"`
	InputText       string            `json:"inputText"`
	Evidence        []LocalAIEvidence `json:"evidence"`
	Budget          LocalAIBudget     `json:"budget"`
	Expires         time.Time         `json:"expires"`
}

func (LocalAIReview) Format(s fmt.State, _ rune) { io.WriteString(s, "[private local AI review]") }

type LocalAIStatus struct {
	JobID   string    `json:"jobId"`
	Status  string    `json:"status"`
	Code    string    `json:"code,omitempty"`
	Expires time.Time `json:"expires"`
}
type LocalAIResult struct {
	LocalAIStatus
	Text    string `json:"text,omitempty"`
	Finish  string `json:"finish,omitempty"`
	ModelID string `json:"modelId,omitempty"`
}

func (LocalAIResult) Format(s fmt.State, _ rune) { io.WriteString(s, "[private local AI result]") }
