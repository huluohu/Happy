package mcpcatalog

import (
	"bufio"
	"bytes"
	"encoding/json"
	"io"
	"strings"
	"unicode/utf8"
)

type rpcReply struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id"`
	Method  string          `json:"method"`
	Result  json.RawMessage `json:"result"`
	Error   json.RawMessage `json:"error"`
}

func decodeCatalogRPC(raw []byte) (rpcReply, error) {
	var reply rpcReply
	if !utf8.Valid(raw) || json.Unmarshal(raw, &reply) != nil {
		return rpcReply{}, errReply
	}
	return reply, nil
}

// readEventReply reads a single request-scoped SSE response, never opening a
// standalone subscription, recording a cursor, or responding to notifications.
func readEventReply(body io.Reader) (rpcReply, error) {
	return readEventReplyWith(body, decodeCatalogRPC)
}

func readEventReplyWith(body io.Reader, decode func([]byte) (rpcReply, error)) (rpcReply, error) {
	const maxLines, maxLine = 256, 8 << 10
	reader := bufio.NewReaderSize(io.LimitReader(body, maxReply+1), 4096)
	var line, data []byte
	var count, total int
	var afterCR bool
	for count < maxLines {
		b, err := reader.ReadByte()
		if err != nil {
			break // EOF without a blank-line-terminated response is incomplete.
		}
		total++
		if total > maxReply {
			break
		}
		if afterCR {
			afterCR = false
			if b == '\n' {
				continue
			}
		}
		if b != '\r' && b != '\n' {
			if len(line) >= maxLine {
				break
			}
			line = append(line, b)
			continue
		}
		afterCR = b == '\r'
		if count == 0 {
			line = bytes.TrimPrefix(line, []byte("\xef\xbb\xbf"))
		}
		count++
		if len(line) == 0 {
			if len(data) == 0 {
				continue
			}
			reply, err := decode(data)
			if err != nil || reply.JSONRPC != "2.0" {
				return rpcReply{}, errReply
			}
			if !strings.HasPrefix(reply.Method, "notifications/") || reply.ID != nil || reply.Result != nil || reply.Error != nil {
				return reply, nil
			}
			// Consume notification but don't emit, interpret or store it.
			data = data[:0]
			continue
		}
		field, value, _ := bytes.Cut(line, []byte(":"))
		if string(field) == "data" {
			value = bytes.TrimPrefix(value, []byte(" "))
			data = append(data, value...)
			data = append(data, '\n')
		}
		line = line[:0]
	}
	return rpcReply{}, errReply
}
