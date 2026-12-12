package truenas

import (
	"encoding/json"
	"testing"
)

func TestDecodeFrame(t *testing.T) {
	good := map[string]func(frame) bool{
		`{"jsonrpc":"2.0","id":3,"result":[1]}`:                         func(f frame) bool { return f.IsResponse && f.ID == 3 },
		`{"jsonrpc":"2.0","id":4,"error":{"code":-1,"message":"no"}}`:   func(f frame) bool { return f.Err != nil && f.Err.Message == "no" },
		`{"jsonrpc":"2.0","id":5,"result":null}`:                        func(f frame) bool { return f.IsResponse },
		`{"jsonrpc":"2.0","method":"collection_update","params":{}}`:    func(f frame) bool { return !f.IsResponse && f.Method == "collection_update" },
		`{"jsonrpc":"2.0","id":1,"method":"x"}`:                         func(f frame) bool { return f.Ignored && !f.IsResponse },
		`{"jsonrpc":"2.0","id":null,"error":{"code":-1,"message":"x"}}`: func(f frame) bool { return f.Ignored },
	}
	for in, ok := range good {
		f, err := decodeFrame([]byte(in))
		if err != nil || !ok(f) {
			t.Errorf("%s: %+v %v", in, f, err)
		}
	}
	for _, in := range []string{
		``, `null`, `[]`, `{}`, `{"jsonrpc":"1.0","id":1,"result":1}`,
		`{"jsonrpc":"2.0","id":"a","result":1}`, `{"jsonrpc":"2.0","id":1}`,
		`{"jsonrpc":"2.0"}`,
	} {
		if _, err := decodeFrame([]byte(in)); err == nil {
			t.Errorf("%q: want error", in)
		}
	}
}

func FuzzDecodeFrame(f *testing.F) {
	for _, s := range []string{
		`{"jsonrpc":"2.0","id":1,"result":{"response_type":"SUCCESS"}}`,
		`{"jsonrpc":"2.0","method":"collection_update","params":{"msg":"added","collection":"alert.list","id":"a","fields":{"id":"a","datetime":{"$date":1}}}}`,
		`{"jsonrpc":"2.0","id":2,"error":{"code":-32001,"message":"Not authorized"}}`,
		`{`, `null`, `{"jsonrpc":"2.0","id":1e400,"result":1}`,
	} {
		f.Add([]byte(s))
	}
	f.Fuzz(func(t *testing.T, b []byte) {
		fr, err := decodeFrame(b)
		if err != nil {
			return
		}
		if fr.Ignored {
			return
		}
		if fr.IsResponse == (fr.Method != "") {
			t.Fatalf("frame is both or neither: %+v", fr)
		}
		if fr.IsResponse && fr.Result == nil && fr.Err == nil {
			t.Fatalf("response without payload: %+v", fr)
		}
		if fr.Method == "collection_update" {
			// Downstream decoding must not panic either.
			var u collectionUpdate
			if json.Unmarshal(fr.Params, &u) == nil {
				_ = u.kind()
				_ = u.idString()
				var a Alert
				_ = json.Unmarshal(u.Fields, &a)
			}
		}
	})
}
