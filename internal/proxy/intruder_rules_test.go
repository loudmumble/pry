package proxy

import "testing"

func TestProcessingRuleValidate(t *testing.T) {
	good := []ProcessingRule{
		{Type: "prefix", Value: "x"}, {Type: "url_encode"},
		{Type: "match_replace", Value: "a+/b"}, {Type: "match_replace", Value: `{"match":"a","replace":"b"}`},
		{Type: "encode", Value: "base64"}, {Type: "decode", Value: "hex"},
		{Type: "hash", Value: "sha256"}, {Type: "skip_if_matches", Value: "^admin$"},
	}
	for _, r := range good {
		if err := r.Validate(); err != nil {
			t.Errorf("%+v: unexpected error %v", r, err)
		}
	}
	bad := []ProcessingRule{
		{Type: "bogus"}, {Type: "encode", Value: "rot99"}, {Type: "hash", Value: "crc32"},
		{Type: "match_replace", Value: "([/x"}, {Type: "match_replace", Value: "noslash"},
		{Type: "skip_if_matches", Value: "(["},
	}
	for _, r := range bad {
		if err := r.Validate(); err == nil {
			t.Errorf("%+v: expected an error", r)
		}
	}
}
