package output

import (
	"strings"
)

// Table formats tabular data with column alignment and optional truncation.
type Table struct {
	Headers  []string
	Rows     [][]string
	MaxWidth int // 0 means use TermWidth()
}

// Render formats the table as an aligned string with header underlines.
// Columns are sized to fit content, truncated if they would exceed MaxWidth.
func (t *Table) Render() string {
	if len(t.Headers) == 0 {
		return ""
	}

	maxW := t.MaxWidth
	if maxW <= 0 {
		maxW = TermWidth()
	}

	cols := len(t.Headers)

	// Calculate natural column widths from headers and data.
	widths := make([]int, cols)
	for i, h := range t.Headers {
		if len(h) > widths[i] {
			widths[i] = len(h)
		}
	}
	for _, row := range t.Rows {
		for i := 0; i < cols && i < len(row); i++ {
			if len(row[i]) > widths[i] {
				widths[i] = len(row[i])
			}
		}
	}

	// Shrink columns proportionally if total exceeds maxW.
	sep := 2
	totalSep := sep * (cols - 1)
	if cols == 1 {
		totalSep = 0
	}
	totalW := totalSep
	for _, w := range widths {
		totalW += w
	}
	if totalW > maxW && maxW > totalSep {
		available := maxW - totalSep
		for i := range widths {
			widths[i] = (widths[i] * available) / (totalW - totalSep)
			if widths[i] < 3 {
				widths[i] = 3
			}
		}
	}

	var b strings.Builder

	// Header row.
	for i, h := range t.Headers {
		if i > 0 {
			b.WriteString("  ")
		}
		b.WriteString(padCell(h, widths[i]))
	}
	b.WriteByte('\n')

	// Underline row.
	for i, w := range widths {
		if i > 0 {
			b.WriteString("  ")
		}
		b.WriteString(strings.Repeat("-", w))
	}
	b.WriteByte('\n')

	// Data rows.
	for _, row := range t.Rows {
		for i := 0; i < cols; i++ {
			if i > 0 {
				b.WriteString("  ")
			}
			cell := ""
			if i < len(row) {
				cell = row[i]
			}
			b.WriteString(padCell(cell, widths[i]))
		}
		b.WriteByte('\n')
	}

	return b.String()
}

// padCell right-pads or truncates s to exactly width characters.
func padCell(s string, width int) string {
	if width <= 0 {
		return ""
	}
	if len(s) > width {
		if width > 3 {
			return s[:width-3] + "..."
		}
		return s[:width]
	}
	if len(s) < width {
		return s + strings.Repeat(" ", width-len(s))
	}
	return s
}
