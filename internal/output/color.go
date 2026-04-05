// Package output provides ANSI terminal color helpers for pry CLI output.
// All color functions are TTY-aware: colors are stripped when output is piped.
// No external dependencies — pure stdlib + ANSI escape codes.
package output

import (
	"bytes"
	"encoding/json"
	"encoding/xml"
	"fmt"
	"os"
	"strconv"
	"strings"
	"syscall"
	"time"
	"unsafe"
)

// ANSI escape codes for terminal formatting.
const (
	Reset     = "\033[0m"
	Bold      = "\033[1m"
	Dim       = "\033[2m"
	Red       = "\033[31m"
	Green     = "\033[32m"
	Yellow    = "\033[33m"
	Blue      = "\033[34m"
	Magenta   = "\033[35m"
	Cyan      = "\033[36m"
	White     = "\033[97m"
	BrightRed = "\033[91m"
	BgRed     = "\033[41m"
)

// IsTTY returns true if stdout is a terminal (not piped or redirected).
// Returns false when the NO_COLOR env var is set or TERM=dumb, respecting
// the no-color.org convention.
func IsTTY() bool {
	if os.Getenv("NO_COLOR") != "" || os.Getenv("TERM") == "dumb" {
		return false
	}
	fi, err := os.Stdout.Stat()
	if err != nil {
		return false
	}
	return fi.Mode()&os.ModeCharDevice != 0
}

// ColorWrap wraps text in ANSI color if stdout is a terminal.
// Returns plain text when output is piped.
func ColorWrap(color, text string) string {
	if !IsTTY() {
		return text
	}
	return color + text + Reset
}

// StatusColor returns the ANSI color code for an HTTP status code.
func StatusColor(code int) string {
	switch {
	case code >= 200 && code < 300:
		return Green
	case code >= 300 && code < 400:
		return Cyan
	case code >= 400 && code < 500:
		return Yellow
	case code >= 500:
		return Red
	default:
		return White
	}
}

// SeverityBadge returns a colored, padded severity label like [CRITICAL].
// The badge is always 10 visible characters wide for column alignment.
func SeverityBadge(sev string) string {
	upper := strings.ToUpper(sev)
	badge := fmt.Sprintf("[%-8s]", upper)
	var color string
	switch upper {
	case "CRITICAL":
		color = BrightRed + Bold
	case "HIGH":
		color = Red
	case "MEDIUM":
		color = Yellow
	case "LOW":
		color = Cyan
	case "INFO":
		color = White
	default:
		color = Dim
	}
	return ColorWrap(color, badge)
}

// ProgressBar returns a Unicode progress bar like "████████░░░░".
func ProgressBar(current, total, width int) string {
	if total <= 0 {
		total = 1
	}
	if current > total {
		current = total
	}
	if current < 0 {
		current = 0
	}
	filled := (current * width) / total
	empty := width - filled
	return strings.Repeat("█", filled) + strings.Repeat("░", empty)
}

// winsize is the struct returned by the TIOCGWINSZ ioctl.
type winsize struct {
	Row    uint16
	Col    uint16
	Xpixel uint16
	Ypixel uint16
}

// TermWidth returns the actual terminal width via ioctl, falls back to
// $COLUMNS, then defaults to 120.
func TermWidth() int {
	var ws winsize
	_, _, errno := syscall.Syscall(
		syscall.SYS_IOCTL,
		uintptr(syscall.Stdout),
		uintptr(syscall.TIOCGWINSZ),
		uintptr(unsafe.Pointer(&ws)),
	)
	if errno == 0 && ws.Col > 0 {
		return int(ws.Col)
	}
	if w := os.Getenv("COLUMNS"); w != "" {
		if n, err := strconv.Atoi(w); err == nil && n > 0 {
			return n
		}
	}
	return 120
}

// RelativeTime formats a time as relative ("2m ago") when recent,
// or absolute ("2006-01-02 15:04") when older than 24 hours.
func RelativeTime(t time.Time) string {
	if t.IsZero() {
		return "-"
	}
	d := time.Since(t)
	switch {
	case d < time.Minute:
		return fmt.Sprintf("%ds ago", int(d.Seconds()))
	case d < time.Hour:
		return fmt.Sprintf("%dm ago", int(d.Minutes()))
	case d < 24*time.Hour:
		return fmt.Sprintf("%dh ago", int(d.Hours()))
	default:
		return t.Format("2006-01-02 15:04")
	}
}

// FormatJSONBody pretty-prints a JSON string with indentation.
// Returns the original string if parsing fails.
func FormatJSONBody(s string) string {
	s = strings.TrimSpace(s)
	if s == "" {
		return s
	}
	var parsed interface{}
	if err := json.Unmarshal([]byte(s), &parsed); err != nil {
		return s
	}
	pretty, err := json.MarshalIndent(parsed, "", "  ")
	if err != nil {
		return s
	}
	return string(pretty)
}

// FormatXMLBody pretty-prints XML/HTML with indentation.
// Returns the original string if parsing fails.
func FormatXMLBody(s string) string {
	s = strings.TrimSpace(s)
	if s == "" {
		return s
	}

	decoder := xml.NewDecoder(strings.NewReader(s))
	decoder.Strict = false
	decoder.AutoClose = xml.HTMLAutoClose
	decoder.Entity = xml.HTMLEntity

	var buf bytes.Buffer
	encoder := xml.NewEncoder(&buf)
	encoder.Indent("", "  ")

	tokenCount := 0
	for {
		tok, err := decoder.Token()
		if err != nil {
			break
		}
		if err := encoder.EncodeToken(tok); err != nil {
			break
		}
		tokenCount++
	}
	encoder.Flush()

	if tokenCount == 0 || buf.Len() == 0 {
		return s
	}
	return buf.String()
}
