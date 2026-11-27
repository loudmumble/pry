package main

import (
	"bytes"
	"encoding/json"
	"testing"

	"github.com/loudmumble/pry/pkg/proxy"
)

func TestHistoryListEntryJSON(t *testing.T) {
	big := bytes.Repeat([]byte("a"), historyListBodyLimit+10)
	e := &proxy.RequestEntry{ID: "e1", Method: "POST", RequestBody: []byte("small"), ResponseBody: big}
	cp := *e
	cp.RequestBody = listBody(e.RequestBody)
	cp.ResponseBody = listBody(e.ResponseBody)
	item := HistoryListEntry{RequestEntry: &cp, ResponseBodyTruncated: true, ResponseBodySize: len(big), RequestBodySize: 5}

	raw, err := json.Marshal(item)
	if err != nil {
		t.Fatal(err)
	}
	var got map[string]interface{}
	if err := json.Unmarshal(raw, &got); err != nil {
		t.Fatal(err)
	}
	// The embedded entry's fields sit at the top level, as the UI expects.
	if got["id"] != "e1" || got["method"] != "POST" {
		t.Errorf("entry fields not flattened: %v", got)
	}
	if got["response_body_truncated"] != true || got["request_body_truncated"] != false {
		t.Errorf("flags wrong: %v %v", got["response_body_truncated"], got["request_body_truncated"])
	}
	if int(got["response_body_size"].(float64)) != len(big) {
		t.Errorf("size %v", got["response_body_size"])
	}
	if len(cp.ResponseBody) != historyListBodyLimit {
		t.Errorf("list body is %d bytes, want %d", len(cp.ResponseBody), historyListBodyLimit)
	}
	if len(e.ResponseBody) != len(big) {
		t.Error("the stored entry was modified")
	}
}
