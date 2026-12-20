package cloudstorage

import (
	"regexp"
	"strings"
)

const baiduBrokerAttemptKeyLength = len("baidu-") + 64 + len(".attempt")

var baiduBrokerAttemptKey = regexp.MustCompile(`^baidu-[a-f0-9]{64}\.attempt$`)

var baiduBrokerRecordFormats = map[string]*regexp.Regexp{
	".pair-intent":   regexp.MustCompile(`^BP1 [a-f0-9]{64} [a-f0-9]{64}\n$`),
	".pair-stored":   regexp.MustCompile(`^BS1 [1-9][0-9]{0,19} [a-f0-9]{64}\n$`),
	".pair-ready":    regexp.MustCompile(`^BR1 [a-f0-9]{64}\n$`),
	".timed-attempt": regexp.MustCompile(`^BT1 [a-f0-9]{64}\n$`),
	".timed-settled": regexp.MustCompile(`^BTD1 [a-f0-9]{64}\n$`),
}

func baiduBrokerHistoryEntry(name string) (string, *regexp.Regexp) {
	if len(name) < baiduBrokerAttemptKeyLength || !baiduBrokerAttemptKey.MatchString(name[:baiduBrokerAttemptKeyLength]) {
		return "", nil
	}
	return name[:baiduBrokerAttemptKeyLength], baiduBrokerRecordFormats[name[baiduBrokerAttemptKeyLength:]]
}

func validBaiduBrokerHistory(q baiduHostJournalRequest) bool {
	if !validBaiduUpload(q.Name, q.SHA, q.Size) {
		return false
	}
	if q.Op == "history-slot" {
		return q.Entry == "" && len(q.Record) == 0
	}
	_, format := baiduBrokerHistoryEntry(q.Entry)
	if format == nil {
		return false
	}
	switch q.Op {
	case "history-read":
		return len(q.Record) == 0
	case "history-create":
		return len(q.Record) <= 160 && format.Match(q.Record)
	case "history-closure":
		return len(q.Record) == 0 && strings.HasSuffix(q.Entry, ".timed-settled")
	}
	return false
}

// Even a valid-looking record name must be derived from this connection's
// exact approved application, folder and already-reserved content. The host
// never opens an arbitrary path or accepts an absence result on an old pin.
func dispatchBaiduBrokerHistory(f baiduUploadFence, app, folder string, q baiduHostJournalRequest) (byte, []byte) {
	journal, ok := f.(baiduTimedHistoryFence)
	if !ok {
		return baiduJournalUnavailable, nil
	}
	file := BaiduFileDigest{Name: q.Name, SHA256: q.SHA, Size: q.Size}
	key, slot, ok := journal.historySlot(app, folder, file)
	if !ok || slot == ([32]byte{}) || !baiduBrokerAttemptKey.MatchString(key) {
		return baiduJournalUnavailable, nil
	}
	if q.Op == "history-slot" {
		return baiduJournalHistory, append([]byte(key), slot[:]...)
	}
	entryKey, format := baiduBrokerHistoryEntry(q.Entry)
	if format == nil || entryKey != key {
		return baiduJournalUnavailable, nil
	}
	switch q.Op {
	case "history-read":
		if body := journal.historyRead(q.Entry); len(body) <= 160 && format.Match(body) {
			return baiduJournalHistory, body
		}
	case "history-create":
		if journal.historyCreate(q.Entry, q.Record) {
			return baiduJournalReserved, nil
		}
	case "history-closure":
		switch journal.timedClosureState(q.Entry) {
		case baiduTimedClosurePresent:
			return baiduJournalPresent, nil
		case baiduTimedClosureAbsent:
			return baiduJournalAbsent, nil
		}
	}
	return baiduJournalUnavailable, nil
}

func (f *baiduHostJournalClient) historySlot(app, folder string, file BaiduFileDigest) (string, [32]byte, bool) {
	var slot [32]byte
	code, raw := f.exchange(app, folder, baiduHostJournalRequest{Version: 1, Op: "history-slot", Name: file.Name, SHA: file.SHA256, Size: file.Size})
	if code != baiduJournalHistory || len(raw) != baiduBrokerAttemptKeyLength+len(slot) ||
		!baiduBrokerAttemptKey.Match(raw[:baiduBrokerAttemptKeyLength]) {
		return "", slot, false
	}
	key := string(raw[:baiduBrokerAttemptKeyLength])
	copy(slot[:], raw[baiduBrokerAttemptKeyLength:])
	if slot == ([32]byte{}) {
		return "", slot, false
	}
	f.historyFiles.Store(key, file)
	return key, slot, true
}

func (f *baiduHostJournalClient) historyCommand(op, entry string, raw []byte) (byte, []byte) {
	key, format := baiduBrokerHistoryEntry(entry)
	if format == nil {
		return baiduJournalUnavailable, nil
	}
	value, ok := f.historyFiles.Load(key)
	file, valid := value.(BaiduFileDigest)
	if !ok || !valid {
		return baiduJournalUnavailable, nil
	}
	q := baiduHostJournalRequest{Version: 1, Op: op, Name: file.Name, SHA: file.SHA256,
		Size: file.Size, Entry: entry, Record: raw}
	return f.exchange(f.app, f.folder, q)
}

func (f *baiduHostJournalClient) historyRead(entry string) []byte {
	code, raw := f.historyCommand("history-read", entry, nil)
	if code != baiduJournalHistory {
		return nil
	}
	_, format := baiduBrokerHistoryEntry(entry)
	if format == nil || !format.Match(raw) {
		return nil
	}
	return raw
}

func (f *baiduHostJournalClient) historyCreate(entry string, raw []byte) bool {
	code, _ := f.historyCommand("history-create", entry, raw)
	return code == baiduJournalReserved
}

func (f *baiduHostJournalClient) timedClosureState(entry string) baiduTimedClosureState {
	code, _ := f.historyCommand("history-closure", entry, nil)
	switch code {
	case baiduJournalAbsent:
		return baiduTimedClosureAbsent
	case baiduJournalPresent:
		return baiduTimedClosurePresent
	}
	return baiduTimedClosureUnknown
}
