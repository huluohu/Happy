package cloudstorage

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"sync"
	"time"
	"unicode/utf8"

	"happy.local/happy/internal/jsonbound"
)

const (
	baiduJournalWireLimit = 2048 // A filename may expand 6x plus a bounded history record.
	baiduJournalWireWait  = 2 * time.Second
)

const (
	baiduJournalUnavailable = 'u'
	baiduJournalBound       = 'b'
	baiduJournalAbsent      = 'a'
	baiduJournalExact       = 'e'
	baiduJournalDifferent   = 'd'
	baiduJournalReserved    = 'r'
	baiduJournalHistory     = 'h'
	baiduJournalPresent     = 'p'
)

type baiduHostJournalRequest struct {
	Version int    `json:"v"`
	Op      string `json:"op"`
	Name    string `json:"name,omitempty"`
	SHA     string `json:"sha,omitempty"`
	Size    int    `json:"size,omitempty"`
	Entry   string `json:"entry,omitempty"`
	Record  []byte `json:"record,omitempty"`
}

func (q baiduHostJournalRequest) valid() bool {
	if q.Version != 1 {
		return false
	}
	if q.Entry != "" || len(q.Record) != 0 || q.Op == "history-slot" {
		return validBaiduBrokerHistory(q)
	}
	switch q.Op {
	case "bound":
		return q.Name == "" && q.SHA == "" && q.Size == 0
	case "lookup":
		// A roster can know a local name before reading its bytes. This
		// query is only a presence check, never an exact match or a write.
		return q.SHA == "" && q.Size == 0 && validBaiduUploadName(q.Name) || validBaiduUpload(q.Name, q.SHA, q.Size)
	case "reserve":
		return validBaiduUpload(q.Name, q.SHA, q.Size)
	}
	return false
}

// The first byte can occur after an idle schedule interval. A partial frame
// cannot hold the one already-authorized connection open indefinitely.
func readBaiduHostJournalRequest(c net.Conn) (baiduHostJournalRequest, bool) {
	var q baiduHostJournalRequest
	var n [4]byte
	if c.SetReadDeadline(time.Time{}) != nil {
		return q, false
	}
	if _, err := io.ReadFull(c, n[:1]); err != nil || c.SetReadDeadline(time.Now().Add(baiduJournalWireWait)) != nil {
		return q, false
	}
	if _, err := io.ReadFull(c, n[1:]); err != nil {
		return q, false
	}
	size := binary.BigEndian.Uint32(n[:])
	if size == 0 || size > baiduJournalWireLimit {
		return q, false
	}
	raw := make([]byte, size)
	fields := map[string]bool{"v": true, "op": true, "name": true, "sha": true, "size": true, "entry": true, "record": true}
	if _, err := io.ReadFull(c, raw); err != nil || !utf8.Valid(raw) || !jsonbound.ValidUnicodeEscapes(raw) ||
		jsonbound.DecodeObject(raw, fields, &q) != nil || !q.valid() {
		return q, false
	}
	canonical, err := json.Marshal(q)
	return q, err == nil && bytes.Equal(raw, canonical)
}

// Only accepts an already-admitted channel for the exact reviewed app and
// folder. These identifiers are local configuration, never broker inputs.
// This service does not transfer bytes, credentials or provider receipts.
func serveBaiduHostJournal(ctx context.Context, c net.Conn, app, folder string, f baiduUploadFence, live func() bool) {
	defer c.Close()
	stop := context.AfterFunc(ctx, func() { _ = c.Close() })
	defer stop()
	active := func() bool { return ctx.Err() == nil && live != nil && live() && f != nil && f.bound() }
	for {
		q, ok := readBaiduHostJournalRequest(c)
		if !ok || !active() {
			return
		}
		result := byte(baiduJournalUnavailable)
		var payload []byte
		switch q.Op {
		case "bound":
			result = baiduJournalBound
		case "lookup":
			switch f.lookupPriorBaidu(app, folder, q.Name, q.SHA, q.Size) {
			case baiduPriorAbsent:
				result = baiduJournalAbsent
			case baiduPriorExact:
				result = baiduJournalDifferent
				if q.SHA != "" && q.Size > 0 {
					result = baiduJournalExact
				}
			case baiduPriorDifferent:
				result = baiduJournalDifferent
			}
		case "reserve":
			if f.reserveBaidu(app, folder, q.Name, q.SHA, q.Size) == nil {
				result = baiduJournalReserved
			}
		default:
			result, payload = dispatchBaiduBrokerHistory(f, app, folder, q)
		}
		if !active() || c.SetWriteDeadline(time.Now().Add(baiduJournalWireWait)) != nil {
			return
		}
		if n, err := c.Write([]byte{result}); n != 1 || err != nil {
			return
		}
		if result == baiduJournalHistory && writeBaiduEnrollmentFrame(c, payload) != nil {
			return
		}
	}
}

type baiduHostJournalClient struct {
	ctx          context.Context
	conn         net.Conn
	app, folder  string
	mu           sync.Mutex
	historyFiles sync.Map
}

func newBaiduHostJournalClient(ctx context.Context, c net.Conn, app, folder string) *baiduHostJournalClient {
	return &baiduHostJournalClient{ctx: ctx, conn: c, app: app, folder: folder}
}

func (f *baiduHostJournalClient) command(app, folder, op, name, digest string, size int) byte {
	result, _ := f.exchange(app, folder, baiduHostJournalRequest{Version: 1, Op: op, Name: name, SHA: digest, Size: size})
	return result
}

func (f *baiduHostJournalClient) exchange(app, folder string, q baiduHostJournalRequest) (byte, []byte) {
	if f == nil || f.app == "" || f.folder == "" || app != f.app || folder != f.folder || !q.valid() {
		return baiduJournalUnavailable, nil
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.conn == nil {
		return baiduJournalUnavailable, nil
	}
	closeWire := func() (byte, []byte) {
		_ = f.conn.Close()
		f.conn = nil
		return baiduJournalUnavailable, nil
	}
	due := time.Now().Add(baiduJournalWireWait)
	if d, ok := f.ctx.Deadline(); ok && d.Before(due) {
		due = d
	}
	if f.ctx.Err() != nil || f.conn.SetDeadline(due) != nil {
		return closeWire()
	}
	raw, err := json.Marshal(q)
	if err != nil || len(raw) > baiduJournalWireLimit || writeBaiduEnrollmentFrame(f.conn, raw) != nil {
		return closeWire()
	}
	var result [1]byte
	if _, err := io.ReadFull(f.conn, result[:]); err != nil || f.ctx.Err() != nil {
		return closeWire()
	}
	allowed := map[string]string{"bound": "bu", "lookup": "aedu", "reserve": "ru", "history-slot": "hu",
		"history-read": "hu", "history-create": "ru", "history-closure": "apu"}
	for _, accepted := range allowed[q.Op] {
		if result[0] == byte(accepted) {
			if result[0] == baiduJournalHistory {
				payload, err := readBaiduEnrollmentFrame(f.conn)
				if err != nil || len(payload) > 160 {
					return closeWire()
				}
				return result[0], payload
			}
			return result[0], nil
		}
	}
	return closeWire()
}

func (f *baiduHostJournalClient) bound() bool {
	return f.command(f.app, f.folder, "bound", "", "", 0) == baiduJournalBound
}

func (f *baiduHostJournalClient) lookupPriorBaidu(app, folder, name, digest string, size int) baiduPriorAttempt {
	switch f.command(app, folder, "lookup", name, digest, size) {
	case baiduJournalAbsent:
		return baiduPriorAbsent
	case baiduJournalExact:
		if digest != "" && size > 0 {
			return baiduPriorExact
		}
		return baiduPriorUnavailable
	case baiduJournalDifferent:
		return baiduPriorDifferent
	default:
		return baiduPriorUnavailable
	}
}

func (f *baiduHostJournalClient) priorExactBaidu(app, folder, name, digest string, size int) bool {
	return f.lookupPriorBaidu(app, folder, name, digest, size) == baiduPriorExact
}

func (f *baiduHostJournalClient) reserveBaidu(app, folder, name, digest string, size int) error {
	if f.command(app, folder, "reserve", name, digest, size) != baiduJournalReserved {
		return ErrBaiduUploadReserved
	}
	return nil
}

// This constructor is for an independently reviewed, owner-bound host
// session. It does not turn a read-only connection into a write grant.
func newBaiduRelayedHostJournalBrowser(id, secret, callback, folder, relay string, journal *baiduHostJournalClient, currentData func() bool, scheduled bool, transport ...http.RoundTripper) (*BrowserConnection, error) {
	if journal == nil || journal.app != id || journal.folder != folder || currentData == nil || !currentData() || !journal.bound() {
		return nil, ErrScope
	}
	connection, err := NewBaiduRelayedDirectoryBrowser(id, secret, callback, folder, relay, transport...)
	if err != nil {
		return nil, err
	}
	if !currentData() || !journal.bound() {
		return nil, ErrScope
	}
	connection.baiduUpload = &baiduBrowserUpload{app: id, fence: journal, manualOnly: !scheduled, currentData: currentData}
	return connection, nil
}
