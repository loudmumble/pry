package cmd

import (
	"bytes"
	"strings"
	"testing"
)

func TestRootCmd(t *testing.T) {
	buf := new(bytes.Buffer)
	rootCmd.SetOut(buf)
	rootCmd.SetErr(buf)
	rootCmd.SetArgs([]string{"--help"})
	err := rootCmd.Execute()
	if err != nil {
		t.Fatalf("root --help failed: %v", err)
	}
	output := buf.String()
	if !strings.Contains(output, "Proteus") {
		t.Error("expected 'Proteus' in help output")
	}
}

func TestRootCmdVersion(t *testing.T) {
	buf := new(bytes.Buffer)
	rootCmd.SetOut(buf)
	rootCmd.SetErr(buf)
	rootCmd.SetArgs([]string{"--version"})
	err := rootCmd.Execute()
	if err != nil {
		t.Fatalf("root --version failed: %v", err)
	}
}

func TestProxyCmdHelp(t *testing.T) {
	buf := new(bytes.Buffer)
	rootCmd.SetOut(buf)
	rootCmd.SetErr(buf)
	rootCmd.SetArgs([]string{"proxy", "--help"})
	err := rootCmd.Execute()
	if err != nil {
		t.Fatalf("proxy --help failed: %v", err)
	}
	if !strings.Contains(buf.String(), "intercepting") {
		t.Errorf("expected 'intercepting' in proxy help, got: %s", buf.String())
	}
}

func TestRepeatCmdNoURL(t *testing.T) {
	buf := new(bytes.Buffer)
	repeatCmd.SetOut(buf)
	repeatCmd.SetErr(buf)
	repeatURL = ""
	err := repeatCmd.RunE(repeatCmd, nil)
	if err == nil {
		t.Error("expected error when no URL provided")
	}
}

func TestInterceptCmdHelp(t *testing.T) {
	buf := new(bytes.Buffer)
	interceptCmd.SetOut(buf)
	interceptCmd.SetArgs([]string{"--help"})
	err := interceptCmd.Execute()
	if err != nil {
		t.Fatalf("intercept --help failed: %v", err)
	}
}

func TestBurpImportCmdNoFile(t *testing.T) {
	importFile = ""
	err := burpImportCmd.RunE(burpImportCmd, nil)
	if err == nil {
		t.Error("expected error when no file provided")
	}
}

func TestBurpExportCmdNoInput(t *testing.T) {
	exportInput = ""
	err := burpExportCmd.RunE(burpExportCmd, nil)
	if err == nil {
		t.Error("expected error when no input provided")
	}
}

func TestDomInjectCmdPresets(t *testing.T) {
	buf := new(bytes.Buffer)
	domInjectCmd.SetOut(buf)
	domListPresets = true
	domInputFile = ""
	err := domInjectCmd.RunE(domInjectCmd, nil)
	domListPresets = false
	if err != nil {
		t.Fatalf("dom-inject --presets failed: %v", err)
	}
	if !strings.Contains(buf.String(), "XSS") {
		t.Error("expected XSS preset in output")
	}
}

func TestDomInjectCmdNoFile(t *testing.T) {
	domListPresets = false
	domInputFile = ""
	err := domInjectCmd.RunE(domInjectCmd, nil)
	if err == nil {
		t.Error("expected error when no file provided")
	}
}

func TestInteractshCmdHelp(t *testing.T) {
	buf := new(bytes.Buffer)
	interactshCmd.SetOut(buf)
	interactshCmd.SetArgs([]string{"--help"})
	err := interactshCmd.Execute()
	if err != nil {
		t.Fatalf("interactsh --help failed: %v", err)
	}
}

func TestEncodeCmdList(t *testing.T) {
	buf := new(bytes.Buffer)
	encodeCmd.SetOut(buf)
	encodeListEncodings = true
	err := encodeCmd.RunE(encodeCmd, nil)
	encodeListEncodings = false
	if err != nil {
		t.Fatalf("encode --list failed: %v", err)
	}
	if !strings.Contains(buf.String(), "base64") {
		t.Error("expected base64 in encoding list")
	}
}

func TestHashCmdHelp(t *testing.T) {
	buf := new(bytes.Buffer)
	hashCmd.SetOut(buf)
	hashCmd.SetArgs([]string{"--help"})
	err := hashCmd.Execute()
	if err != nil {
		t.Fatalf("hash --help failed: %v", err)
	}
}

func TestCompareCmdNoItems(t *testing.T) {
	compareItem1 = ""
	compareItem2 = ""
	err := compareCmd.RunE(compareCmd, nil)
	if err == nil {
		t.Error("expected error when no items provided")
	}
}

func TestCompareCmdWithItems(t *testing.T) {
	buf := new(bytes.Buffer)
	compareCmd.SetOut(buf)
	compareItem1 = "hello"
	compareItem2 = "world"
	compareMode = "lines"
	err := compareCmd.RunE(compareCmd, nil)
	if err != nil {
		t.Fatalf("compare failed: %v", err)
	}
	if !strings.Contains(buf.String(), "modified") {
		t.Error("expected diff output")
	}
}

func TestAnalyzeCmdNoURL(t *testing.T) {
	analyzeURL = ""
	err := analyzeCmd.RunE(analyzeCmd, nil)
	if err == nil {
		t.Error("expected error when no URL provided")
	}
}

func TestDetectFormatBurpXML(t *testing.T) {
	format := detectFormat("report.xml", []byte("<issues>"))
	if format != "burp-xml" {
		t.Errorf("expected burp-xml, got %s", format)
	}
}

func TestDetectFormatZAPXML(t *testing.T) {
	format := detectFormat("report.xml", []byte("<OWASPZAPReport>"))
	if format != "zap-xml" {
		t.Errorf("expected zap-xml, got %s", format)
	}
}

func TestDetectFormatSARIF(t *testing.T) {
	format := detectFormat("report.sarif", []byte(`{"runs":[]}`))
	if format != "sarif" {
		t.Errorf("expected sarif, got %s", format)
	}
}

func TestDetectFormatJSON(t *testing.T) {
	format := detectFormat("report.json", []byte(`{"site":[]}`))
	if format != "zap-json" {
		t.Errorf("expected zap-json, got %s", format)
	}
}

func TestSmartDecodeCmdNoInput(t *testing.T) {
	smartDecodeInput = ""
	err := smartDecodeCmd.RunE(smartDecodeCmd, nil)
	if err == nil {
		t.Error("expected error when no input")
	}
}

func TestExecuteReturnsNilOnSuccess(t *testing.T) {
	// Test that Execute works without panicking
	rootCmd.SetArgs([]string{"--help"})
	err := Execute()
	if err != nil {
		t.Fatalf("Execute() failed: %v", err)
	}
}

func TestResolveInputPlainString(t *testing.T) {
	result := resolveInput("hello")
	if result != "hello" {
		t.Errorf("expected 'hello', got %s", result)
	}
}

func TestResolveInputFileNotFound(t *testing.T) {
	result := resolveInput("@/nonexistent/file.txt")
	if result != "@/nonexistent/file.txt" {
		t.Error("expected original input when file not found")
	}
}
