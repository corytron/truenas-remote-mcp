package truenas

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
)

// RPCError is a JSON-RPC 2.0 error object returned by the middleware.
type RPCError struct {
	Code    int             `json:"code"`
	Message string          `json:"message"`
	Data    json.RawMessage `json:"data,omitempty"`
}

func (e *RPCError) Error() string {
	return fmt.Sprintf("truenas: rpc error %d: %s", e.Code, e.Message)
}

// frame is one decoded JSON-RPC 2.0 message: a response (ID set), or a
// notification (Method set, no ID).
type frame struct {
	ID     int64 // valid when IsResponse
	Method string
	Params json.RawMessage
	Result json.RawMessage
	Err    *RPCError

	IsResponse bool
	// Ignored: a server-initiated request (method and id) or an error
	// response with a null id. Neither can be answered or matched; the
	// reader logs and skips them rather than killing the session.
	Ignored bool
}

var errBadFrame = errors.New("truenas: malformed JSON-RPC frame")

type rawFrame struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id"`
	Method  string          `json:"method"`
	Params  json.RawMessage `json:"params"`
	Result  json.RawMessage `json:"result"`
	Error   *RPCError       `json:"error"`
}

// decodeFrame parses one text frame. It never panics and never trusts the
// peer: anything that is not a JSON-RPC 2.0 response with an integer id or a
// notification with a method is an error.
func decodeFrame(b []byte) (frame, error) {
	var r rawFrame
	if err := json.Unmarshal(b, &r); err != nil {
		return frame{}, fmt.Errorf("%w: %v", errBadFrame, err)
	}
	if r.JSONRPC != "2.0" {
		return frame{}, fmt.Errorf("%w: jsonrpc version %q", errBadFrame, r.JSONRPC)
	}
	hasID := len(r.ID) > 0 && !bytes.Equal(r.ID, []byte("null"))
	switch {
	case hasID && r.Method != "":
		return frame{Method: r.Method, Ignored: true}, nil
	case !hasID && r.Method == "" && r.Error != nil:
		return frame{Err: r.Error, Ignored: true}, nil
	case hasID && r.Method == "":
		var id int64
		if err := json.Unmarshal(r.ID, &id); err != nil {
			return frame{}, fmt.Errorf("%w: id: %v", errBadFrame, err)
		}
		if r.Error == nil && r.Result == nil {
			return frame{}, fmt.Errorf("%w: response without result or error", errBadFrame)
		}
		return frame{ID: id, Result: r.Result, Err: r.Error, IsResponse: true}, nil
	case !hasID && r.Method != "":
		return frame{Method: r.Method, Params: r.Params}, nil
	default:
		return frame{}, fmt.Errorf("%w: neither response nor notification", errBadFrame)
	}
}

// collectionUpdate is the params of a "collection_update" notification.
// The middleware names the kind "msg" (added/changed/removed); the contract
// calls it "event". Both are accepted, case-insensitively.
type collectionUpdate struct {
	Collection string          `json:"collection"`
	Msg        string          `json:"msg"`
	Event      string          `json:"event"`
	ID         json.RawMessage `json:"id"`
	Fields     json.RawMessage `json:"fields"`
}

func (c collectionUpdate) kind() EventKind {
	k := c.Event
	if k == "" {
		k = c.Msg
	}
	switch strings.ToUpper(k) {
	case "ADDED":
		return EventAdded
	case "CHANGED":
		return EventChanged
	case "REMOVED":
		return EventRemoved
	}
	return 0
}

// idString renders the collection id, which may be a JSON string or number.
func (c collectionUpdate) idString() string {
	var s string
	if json.Unmarshal(c.ID, &s) == nil {
		return s
	}
	var n json.Number
	if json.Unmarshal(c.ID, &n) == nil {
		return n.String()
	}
	return ""
}
