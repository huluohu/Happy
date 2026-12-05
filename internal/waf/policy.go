package waf

type Rule struct {
	ID       int    `json:"id"`
	Phase    int    `json:"phase"`
	Variable string `json:"variable"`
	Operator string `json:"operator"`
	Pattern  string `json:"pattern,omitempty"`
}
type Exception struct {
	Method  string `json:"method"`
	Path    string `json:"path"`
	RuleIDs []int  `json:"ruleIDs"`
	Reason  string `json:"reason"`
}
type Policy struct {
	Version          string      `json:"version"`
	Mode             string      `json:"mode"`
	Rules            []Rule      `json:"rules"`
	Exceptions       []Exception `json:"exceptions,omitempty"`
	MaxRequestBytes  int         `json:"maxRequestBytes"`
	MaxResponseBytes int         `json:"maxResponseBytes"`
	MaxHeaderBytes   int         `json:"maxHeaderBytes"`
	MaxConcurrent    int         `json:"maxConcurrent"`
	TimeoutMillis    int         `json:"timeoutMillis"`
}
type Match struct {
	RuleID int `json:"ruleID"`
	Phase  int `json:"phase"`
}
type Result struct {
	Code     string  `json:"code,omitempty"`
	Digest   string  `json:"digest"`
	Mode     string  `json:"mode"`
	Blocked  bool    `json:"blocked"`
	Matches  []Match `json:"matches"`
	Excepted []int   `json:"excepted,omitempty"`
}
