package core

import (
	"bytes"
	"encoding/json"
	"strings"
)

type jobTag uint8

const (
	jobTagDocker jobTag = iota
	jobTagTerminal
	jobTagFTP
	jobTagDLNA
	jobTagDevice
	jobTagCloudflaredPrepare
	jobTagCloudflaredStart
	jobTagCloudflaredStop
	jobTagWebDAV
	jobTagFiles
	jobTagCount
)

type jobTagStop uint8

const (
	jobTagRootError jobTagStop = iota
	jobTagNotObject
	jobTagKeyError
	jobTagValueError
	jobTagPrefixEnd
)

// jobTagView is a constant-memory fold of this invocation's ordered outer
// key/value events. first records the first successful match's end offset for
// each original streaming predicate; later duplicate/alias events never erase
// it. stop is where the shared scan stopped, NOT a validity or authority proof.
// No raw input or result survives this invocation.
type jobTagView struct {
	first      [jobTagCount]int64
	stopOffset int64
	stop       jobTagStop
}

func (v jobTagView) has(tag jobTag) bool { return v.first[tag] != 0 }
func (v *jobTagView) match(tag jobTag, at int64) {
	if v.first[tag] == 0 {
		v.first[tag] = at
	}
}

// readJobTagView deliberately mirrors the existing streaming detectors' Token /
// Decode prefix, without adding closing-delimiter, EOF, duplicate or Unicode
// validation. A matching prefix remains tagged after a later parse error.
// Callers must retain the original raw codecs and original dispatch priority.
func readJobTagView(raw []byte) (v jobTagView) {
	d := json.NewDecoder(bytes.NewReader(raw))
	token, e := d.Token()
	if e != nil {
		v.stop = jobTagRootError
		v.stopOffset = d.InputOffset()
		return
	}
	if token != json.Delim('{') {
		v.stop = jobTagNotObject
		v.stopOffset = d.InputOffset()
		return
	}
	for d.More() {
		token, e = d.Token()
		if e != nil {
			v.stop = jobTagKeyError
			v.stopOffset = d.InputOffset()
			return
		}
		key, ok := token.(string)
		if !ok {
			v.stop = jobTagKeyError
			v.stopOffset = d.InputOffset()
			return
		}
		var value json.RawMessage
		if d.Decode(&value) != nil {
			v.stop = jobTagValueError
			v.stopOffset = d.InputOffset()
			return
		}
		if !strings.EqualFold(key, "operation") {
			continue
		}
		var operation string
		if json.Unmarshal(value, &operation) != nil {
			continue
		}
		at := d.InputOffset()
		if strings.HasPrefix(strings.ToLower(operation), "docker.") {
			v.match(jobTagDocker, at)
		}
		if terminalOperation(operation) {
			v.match(jobTagTerminal, at)
		}
		if ftpOperation(operation) {
			v.match(jobTagFTP, at)
		}
		if operation == dlnaStartOperation || operation == dlnaStopOperation {
			v.match(jobTagDLNA, at)
		}
		if deviceOperation(operation) {
			v.match(jobTagDevice, at)
		}
		switch operation {
		case cloudflaredPrepareOperation:
			v.match(jobTagCloudflaredPrepare, at)
		case cloudflaredStartOperation:
			v.match(jobTagCloudflaredStart, at)
		case cloudflaredStopOperation:
			v.match(jobTagCloudflaredStop, at)
		case webdavInitializeOperation, webdavReaderGrantOperation:
			v.match(jobTagWebDAV, at)
		case fileInitializeOperation:
			v.match(jobTagFiles, at)
		}
	}
	v.stop = jobTagPrefixEnd
	v.stopOffset = d.InputOffset()
	return
}
