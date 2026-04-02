package proxy

import (
	"testing"
)

func TestFindHTMLComments(t *testing.T) {
	entries := []*RequestEntry{
		{URL: "http://example.com", ResponseBody: []byte("<!-- TODO: remove before production -->")},
		{URL: "http://example.com/empty", ResponseBody: []byte("no comments here")},
		{URL: "http://example.com/short", ResponseBody: []byte("<!-- x -->")},  // too short (< 3 chars trimmed)
		{URL: "http://example.com/multi", ResponseBody: []byte("<!-- first --> text <!-- second -->")},
	}
	findings := FindHTMLComments(entries)
	if len(findings) != 3 {
		t.Fatalf("expected 3 comment findings, got %d", len(findings))
	}
	if findings[0].Type != "comment" {
		t.Errorf("expected type 'comment', got %q", findings[0].Type)
	}
	if findings[0].Evidence != "TODO: remove before production" {
		t.Errorf("unexpected evidence: %q", findings[0].Evidence)
	}
}

func TestFindInlineScripts(t *testing.T) {
	entries := []*RequestEntry{
		{URL: "http://example.com", ResponseBody: []byte(`<script>alert(1)</script>`)},
		{URL: "http://example.com/ext", ResponseBody: []byte(`<script src="app.js"></script>`)},
	}
	findings := FindInlineScripts(entries)
	if len(findings) != 1 {
		t.Fatalf("expected 1 script finding (external scripts have empty content), got %d", len(findings))
	}
	if findings[0].Evidence != "alert(1)" {
		t.Errorf("unexpected evidence: %q", findings[0].Evidence)
	}
}

func TestFindEmailAddresses(t *testing.T) {
	entries := []*RequestEntry{
		{URL: "http://example.com", ResponseBody: []byte("Contact: admin@example.com and support@test.org")},
	}
	findings := FindEmailAddresses(entries)
	if len(findings) != 2 {
		t.Fatalf("expected 2 email findings, got %d", len(findings))
	}
}

func TestFindEmailAddressesDedup(t *testing.T) {
	entries := []*RequestEntry{
		{URL: "http://example.com", ResponseBody: []byte("admin@example.com admin@example.com")},
	}
	findings := FindEmailAddresses(entries)
	if len(findings) != 1 {
		t.Fatalf("expected 1 deduplicated email, got %d", len(findings))
	}
}

func TestFindHiddenFields(t *testing.T) {
	entries := []*RequestEntry{
		{URL: "http://example.com", ResponseBody: []byte(`<input type="hidden" name="csrf" value="abc123">`)},
	}
	findings := FindHiddenFields(entries)
	if len(findings) != 1 {
		t.Fatalf("expected 1 hidden field, got %d", len(findings))
	}
}

func TestFindPasswordFields(t *testing.T) {
	entries := []*RequestEntry{
		{URL: "http://example.com", ResponseBody: []byte(`<input type="password" name="pw">`)},
	}
	findings := FindPasswordFields(entries)
	if len(findings) != 1 {
		t.Fatalf("expected 1 password field, got %d", len(findings))
	}
}

func TestFindExternalLinks(t *testing.T) {
	entries := []*RequestEntry{
		{URL: "http://example.com/page", ResponseBody: []byte(`<a href="http://evil.com/phish">click</a> <a href="http://example.com/internal">ok</a>`)},
	}
	findings := FindExternalLinks(entries)
	if len(findings) != 1 {
		t.Fatalf("expected 1 external link, got %d", len(findings))
	}
	if findings[0].Evidence != "http://evil.com/phish" {
		t.Errorf("unexpected evidence: %q", findings[0].Evidence)
	}
}

func TestFindServerErrors(t *testing.T) {
	entries := []*RequestEntry{
		{URL: "http://example.com/500", ResponseStatus: 500, ResponseBody: []byte("error")},
		{URL: "http://example.com/ok", ResponseStatus: 200, ResponseBody: []byte("OK")},
		{URL: "http://example.com/trace", ResponseStatus: 200, ResponseBody: []byte("stack trace at line 42")},
	}
	findings := FindServerErrors(entries)
	if len(findings) != 2 {
		t.Fatalf("expected 2 server error findings, got %d", len(findings))
	}
}

func TestFindAllEngagement(t *testing.T) {
	entries := []*RequestEntry{
		{URL: "http://example.com", ResponseStatus: 200, ResponseBody: []byte(
			`<!-- secret --> <script>x=1</script> admin@test.com <input type="hidden" name="t" value="1"> <a href="http://evil.com">x</a>`)},
	}
	findings := FindAllEngagement(entries)
	if len(findings) < 4 {
		t.Fatalf("expected at least 4 engagement findings, got %d", len(findings))
	}
}

func TestTruncateStrUTF8(t *testing.T) {
	// Ensure multi-byte UTF-8 is handled correctly
	input := "Hello 你好世界 test"
	result := truncateStr(input, 8)
	if result != "Hello 你好..." {
		t.Errorf("expected 'Hello 你好...', got %q", result)
	}
}

func TestTruncateStrShort(t *testing.T) {
	result := truncateStr("short", 100)
	if result != "short" {
		t.Errorf("expected 'short', got %q", result)
	}
}

func TestFindHTMLCommentsEmpty(t *testing.T) {
	findings := FindHTMLComments(nil)
	if len(findings) != 0 {
		t.Errorf("expected 0 findings for nil input, got %d", len(findings))
	}
}
