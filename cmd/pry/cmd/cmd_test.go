package cmd

import (
	"bytes"
	"fmt"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/loudmumble/pry/internal/proxy"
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
	if !strings.Contains(output, "pry") {
		t.Error("expected 'pry' in help output")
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
	if !strings.Contains(buf.String(), "removed") {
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

func TestTrackerAddRequiresFields(t *testing.T) {
	trackerFlags.checkName = ""
	trackerFlags.urlPattern = ""
	if err := trackerAddCmd.RunE(trackerAddCmd, nil); err == nil {
		t.Error("expected error when check-name/url missing")
	}
}

func TestTrackerAddAndExport(t *testing.T) {
	db := filepath.Join(t.TempDir(), "tracker.db")

	// add an issue
	trackerFlags.dbPath = db
	trackerFlags.checkName = "Test XSS"
	trackerFlags.urlPattern = "https://example.com/q?x=1"
	trackerFlags.severity = "high"
	trackerFlags.confidence = "firm"
	trackerFlags.parameter = "x"
	trackerFlags.description = "reflected"
	trackerFlags.evidence = ""
	trackerFlags.remediation = ""
	trackerFlags.note = ""
	trackerFlags.tag = ""
	trackerFlags.status = ""

	addBuf := new(bytes.Buffer)
	trackerAddCmd.SetOut(addBuf)
	if err := trackerAddCmd.RunE(trackerAddCmd, nil); err != nil {
		t.Fatalf("tracker add: %v", err)
	}
	if !strings.Contains(addBuf.String(), "ISS-") {
		t.Errorf("expected issue ID in output, got %q", addBuf.String())
	}

	// export as json — reset filter fields shared via trackerFlags
	trackerFlags.exportFormat = "json"
	trackerFlags.output = ""
	trackerFlags.status = ""
	trackerFlags.severity = ""
	trackerFlags.confidence = ""
	trackerFlags.checkName = ""
	trackerFlags.urlPattern = ""
	trackerFlags.tag = ""
	trackerFlags.exportLimit = 100

	expBuf := new(bytes.Buffer)
	trackerExportCmd.SetOut(expBuf)
	if err := trackerExportCmd.RunE(trackerExportCmd, nil); err != nil {
		t.Fatalf("tracker export: %v", err)
	}
	if !strings.Contains(expBuf.String(), "Test XSS") {
		t.Errorf("expected exported issue in output, got %q", expBuf.String())
	}

	// export as sarif must produce valid-looking SARIF
	trackerFlags.exportFormat = "sarif"
	sarifBuf := new(bytes.Buffer)
	trackerExportCmd.SetOut(sarifBuf)
	if err := trackerExportCmd.RunE(trackerExportCmd, nil); err != nil {
		t.Fatalf("tracker export sarif: %v", err)
	}
	if !strings.Contains(sarifBuf.String(), "\"runs\"") {
		t.Errorf("expected SARIF runs in output, got %q", sarifBuf.String())
	}
}

func TestMacroRecordAndList(t *testing.T) {
	dir := t.TempDir()
	histPath := filepath.Join(dir, "history.db")
	storeDir := filepath.Join(dir, "macros")

	// Seed a history DB with two requests to the same host.
	hdb, err := proxy.OpenHistoryDBAt(histPath)
	if err != nil {
		t.Fatalf("open history: %v", err)
	}
	for i, method := range []string{"GET", "POST"} {
		entry := &proxy.RequestEntry{
			ID:              fmt.Sprintf("e%d", i),
			Method:          method,
			URL:             fmt.Sprintf("https://app.local/step%d", i),
			Host:            "app.local",
			Path:            fmt.Sprintf("/step%d", i),
			RequestHeaders:  map[string][]string{"X-Test": {"1"}},
			RequestBody:     []byte("body"),
			ResponseStatus:  200,
			ResponseHeaders: map[string][]string{},
			Timestamp:       time.Now().Add(time.Duration(i) * time.Second),
		}
		if err := hdb.SaveEntry(entry); err != nil {
			t.Fatalf("save entry: %v", err)
		}
	}
	hdb.Close()

	// Record a macro from that history.
	macroHistory = histPath
	macroHost = "app.local"
	macroName = "Test Flow"
	macroLimit = 20
	macroDir = storeDir
	macroOutput = ""
	macroJSON = false

	recBuf := new(bytes.Buffer)
	macroRecordCmd.SetOut(recBuf)
	if err := macroRecordCmd.RunE(macroRecordCmd, nil); err != nil {
		t.Fatalf("macro record: %v", err)
	}
	if !strings.Contains(recBuf.String(), "Steps: 2") {
		t.Errorf("expected 2 steps recorded, got: %s", recBuf.String())
	}

	// List the macro store and confirm the recorded macro appears.
	macroJSON = false
	listBuf := new(bytes.Buffer)
	macroListCmd.SetOut(listBuf)
	if err := macroListCmd.RunE(macroListCmd, nil); err != nil {
		t.Fatalf("macro list: %v", err)
	}
	if !strings.Contains(listBuf.String(), "Test Flow") {
		t.Errorf("expected recorded macro in list, got: %s", listBuf.String())
	}
}

func TestMacroRecordNoHistory(t *testing.T) {
	macroHistory = filepath.Join(t.TempDir(), "empty.db")
	macroHost = "nonexistent.host"
	macroName = ""
	macroOutput = ""
	macroDir = t.TempDir()
	macroJSON = false

	err := macroRecordCmd.RunE(macroRecordCmd, nil)
	if err == nil {
		t.Error("expected error when no matching history entries")
	}
}

func TestResolveInputPlainString(t *testing.T) {
	result, err := resolveInput("hello")
	if err != nil || result != "hello" {
		t.Errorf("expected 'hello', got %q (%v)", result, err)
	}
}

// A missing @file is an error; comparing the literal "@path" text would
// silently report a meaningless diff.
func TestResolveInputFileNotFound(t *testing.T) {
	if _, err := resolveInput("@/nonexistent/file.txt"); err == nil {
		t.Error("expected an error when the file does not exist")
	}
}
