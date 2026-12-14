package burp

import (
	"encoding/base64"
	"testing"
)

func TestBurpXMLDecodesBase64Bodies(t *testing.T) {
	req := base64.StdEncoding.EncodeToString([]byte("GET / HTTP/1.1\r\nHost: a\r\n\r\n"))
	xml := `<issues><issue><serialNumber>1</serialNumber><name>X</name><host>http://a</host><path>/</path><severity>Low</severity>` +
		`<requestresponse><request base64="true">` + req + `</request><response base64="false">HTTP/1.1 200 OK</response></requestresponse></issue></issues>`
	f, err := ParseBurpXML([]byte(xml))
	if err != nil {
		t.Fatal(err)
	}
	if f[0].RawRequest != "GET / HTTP/1.1\r\nHost: a\r\n\r\n" || f[0].RawResponse != "HTTP/1.1 200 OK" {
		t.Fatalf("bodies not decoded: %q / %q", f[0].RawRequest, f[0].RawResponse)
	}
}

// Every severity survives a SARIF export and import.
func TestSARIFRoundTripKeepsSeverity(t *testing.T) {
	var in []Finding
	for _, sev := range []string{"critical", "high", "medium", "low", "info"} {
		in = append(in, Finding{Name: "c-" + sev, Host: "http://a", Path: "/", Severity: sev})
	}
	data, err := ExportFindingsSARIF(in)
	if err != nil {
		t.Fatal(err)
	}
	out, err := ParseSARIF(data)
	if err != nil {
		t.Fatal(err)
	}
	for i := range in {
		if out[i].Severity != in[i].Severity {
			t.Errorf("%s came back as %s", in[i].Severity, out[i].Severity)
		}
	}
}
