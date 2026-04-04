package proxy

import (
	"bufio"
	"bytes"
	"fmt"
	"net/http"
	"os"
	"os/exec"
	"strings"
	"sync/atomic"
)

// Interceptor handles interactive request interception via $EDITOR.
type Interceptor struct {
	enabled atomic.Bool
}

// NewInterceptor creates a new interceptor.
func NewInterceptor() *Interceptor {
	i := &Interceptor{}
	i.enabled.Store(true)
	return i
}

// InterceptRequest opens the request in $EDITOR for modification.
// Returns the decision (forward/drop) and any modified request data.
// If no TTY is available, auto-forwards without modification.
func (i *Interceptor) InterceptRequest(entry *RequestEntry) (*InterceptDecision, error) {
	if !i.enabled.Load() {
		return &InterceptDecision{Action: ActionForward}, nil
	}

	// Check for TTY
	if !isTTY() {
		return &InterceptDecision{Action: ActionForward}, nil
	}

	// Write request to temp file
	tmpFile, err := os.CreateTemp("", "pry-intercept-*.http")
	if err != nil {
		return nil, fmt.Errorf("create temp file: %w", err)
	}
	defer os.Remove(tmpFile.Name())

	// Write in HTTP wire format
	requestLine := fmt.Sprintf("%s %s HTTP/1.1\r\n", entry.Method, entry.Path)
	tmpFile.WriteString(requestLine)
	tmpFile.WriteString(fmt.Sprintf("Host: %s\r\n", entry.Host))
	for key, values := range entry.RequestHeaders {
		for _, v := range values {
			tmpFile.WriteString(fmt.Sprintf("%s: %s\r\n", key, v))
		}
	}
	tmpFile.WriteString("\r\n")
	if len(entry.RequestBody) > 0 {
		tmpFile.Write(entry.RequestBody)
	}
	tmpFile.Close()

	// Open in editor
	editor := getEditor()
	cmd := exec.Command(editor, tmpFile.Name())
	cmd.Stdin = os.Stdin
	cmd.Stdout = os.Stdout
	cmd.Stderr = os.Stderr

	if err := cmd.Run(); err != nil {
		return nil, fmt.Errorf("editor failed: %w", err)
	}

	// Read modified request
	modified, err := os.ReadFile(tmpFile.Name())
	if err != nil {
		return nil, fmt.Errorf("read modified request: %w", err)
	}

	// Check if file is empty (user wants to drop)
	if len(bytes.TrimSpace(modified)) == 0 {
		return &InterceptDecision{Action: ActionDrop}, nil
	}

	// Parse modified request
	reader := bufio.NewReader(bytes.NewReader(modified))
	modReq, err := http.ReadRequest(reader)
	if err != nil {
		// If parsing fails, forward original
		return &InterceptDecision{Action: ActionForward}, nil
	}

	// Extract body
	var modBody []byte
	if modReq.Body != nil {
		buf := new(bytes.Buffer)
		buf.ReadFrom(modReq.Body)
		modBody = buf.Bytes()
		modReq.Body.Close()
	}

	return &InterceptDecision{
		Action:       ActionForward,
		ModifiedReq:  modReq,
		ModifiedBody: modBody,
	}, nil
}

func isTTY() bool {
	fi, err := os.Stdin.Stat()
	if err != nil {
		return false
	}
	return fi.Mode()&os.ModeCharDevice != 0
}

func getEditor() string {
	if editor := os.Getenv("EDITOR"); editor != "" {
		return editor
	}
	// Try common editors
	for _, ed := range []string{"vim", "vi", "nano"} {
		if path, err := exec.LookPath(ed); err == nil {
			_ = path
			return ed
		}
	}
	return "vi"
}

// SetEnabled enables or disables the interceptor.
func (i *Interceptor) SetEnabled(enabled bool) {
	i.enabled.Store(enabled)
}

// formatHeadersForDisplay formats HTTP headers for display in editor.
func formatHeadersForDisplay(headers map[string][]string) string {
	var sb strings.Builder
	for key, values := range headers {
		for _, v := range values {
			sb.WriteString(fmt.Sprintf("%s: %s\r\n", key, v))
		}
	}
	return sb.String()
}
