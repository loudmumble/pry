package bcheck

import (
	"fmt"
	"strings"
)

// isNativeBurpDSL detects official Burp BCheck v2 DSL syntax (e.g.
// "given host then", "given response then", "end if", "send request called").
func isNativeBurpDSL(src string) bool {
	for _, raw := range strings.Split(src, "\n") {
		line := strings.TrimSpace(raw)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		if strings.HasPrefix(line, "given ") && strings.HasSuffix(line, " then") {
			return true
		}
		if line == "end if" {
			return true
		}
	}
	return false
}

// parseBurpDSL parses native Burp Suite BCheck v2 DSL files into Pry's BCheck AST.
// Supports metadata blocks, given <scope> then, send request [called <name>]:,
// if <condition> then ... report issue: ... end if.
func parseBurpDSL(src string) (*BCheck, error) {
	bc := &BCheck{
		Metadata: BCheckMetadata{Tags: []string{}},
	}

	lines := strings.Split(src, "\n")
	i := 0
	for i < len(lines) {
		line := strings.TrimSpace(lines[i])
		if line == "" || strings.HasPrefix(line, "#") {
			i++
			continue
		}

		// metadata:
		if line == "metadata:" {
			i++
			for i < len(lines) {
				raw := lines[i]
				trimmed := strings.TrimSpace(raw)
				if trimmed == "" || strings.HasPrefix(trimmed, "#") {
					i++
					continue
				}
				if !strings.HasPrefix(raw, " ") && !strings.HasPrefix(raw, "\t") {
					break
				}
				k, v, ok := strings.Cut(trimmed, ":")
				if ok {
					key := strings.TrimSpace(k)
					val := unquoteDSL(strings.TrimSpace(v))
					switch key {
					case "language":
						bc.Metadata.Language = val
					case "name":
						bc.Metadata.Name = val
					case "description":
						bc.Metadata.Description = val
					case "author":
						bc.Metadata.Author = val
					case "tags":
						for _, part := range strings.Split(val, ",") {
							if t := strings.TrimSpace(unquoteDSL(part)); t != "" {
								bc.Metadata.Tags = append(bc.Metadata.Tags, t)
							}
						}
					}
				}
				i++
			}
			continue
		}

		// given <target> then
		if strings.HasPrefix(line, "given ") && strings.HasSuffix(line, " then") {
			target := strings.TrimSpace(strings.TrimSuffix(strings.TrimPrefix(line, "given "), " then"))
			if target != "" {
				bc.Given = append(bc.Given, target)
			}
			i++
			continue
		}

		// send request [called <name>]:
		if strings.HasPrefix(line, "send request") && strings.HasSuffix(line, ":") {
			sr := &BCheckSendRequest{Headers: map[string]string{}}
			i++
			for i < len(lines) {
				raw := lines[i]
				trimmed := strings.TrimSpace(raw)
				if trimmed == "" || strings.HasPrefix(trimmed, "#") {
					i++
					continue
				}
				if strings.HasPrefix(trimmed, "if ") || strings.HasPrefix(trimmed, "send request") ||
					strings.HasPrefix(trimmed, "report issue") || trimmed == "end if" ||
					strings.HasPrefix(trimmed, "given ") {
					break
				}
				k, v, ok := strings.Cut(trimmed, ":")
				if ok {
					key := strings.TrimSpace(k)
					val := unquoteDSL(strings.TrimSpace(v))
					switch key {
					case "method":
						sr.Method = val
					case "path", "replacing path":
						sr.Path = val
					case "body", "replacing body":
						sr.Body = val
					case "headers", "replacing headers":
						// Parse indented header key: value lines
						i++
						for i < len(lines) {
							hraw := lines[i]
							htrimmed := strings.TrimSpace(hraw)
							if htrimmed == "" || strings.HasPrefix(htrimmed, "#") {
								i++
								continue
							}
							if !strings.HasPrefix(hraw, "    ") && !strings.HasPrefix(hraw, "\t\t") {
								i-- // let outer loop reprocess
								break
							}
							hk, hv, hok := strings.Cut(htrimmed, ":")
							if hok {
								sr.Headers[unquoteDSL(strings.TrimSpace(hk))] = unquoteDSL(strings.TrimSpace(hv))
							}
							i++
						}
					}
				}
				i++
			}
			bc.Then = append(bc.Then, BCheckStep{SendRequest: sr})
			continue
		}

		// if <expr> then ... [report issue: ...] ... end if
		if strings.HasPrefix(line, "if ") && strings.HasSuffix(line, " then") {
			expr := strings.TrimSpace(strings.TrimSuffix(strings.TrimPrefix(line, "if "), " then"))
			ifBlock := &BCheckCondition{Expression: expr}
			i++
			for i < len(lines) {
				trimmed := strings.TrimSpace(lines[i])
				if trimmed == "" || strings.HasPrefix(trimmed, "#") {
					i++
					continue
				}
				if trimmed == "end if" {
					i++
					break
				}
				if trimmed == "report issue:" || trimmed == "report issue and continue:" {
					ri := parseDSLReportIssue(lines, &i)
					ifBlock.Then = append(ifBlock.Then, ri)
					continue
				}
				i++
			}
			bc.Then = append(bc.Then, BCheckStep{If: ifBlock})
			continue
		}

		// Top-level report issue:
		if line == "report issue:" || line == "report issue and continue:" {
			ri := parseDSLReportIssue(lines, &i)
			bc.Then = append(bc.Then, BCheckStep{ReportIssue: &ri})
			continue
		}

		i++
	}

	if bc.Metadata.Name == "" {
		return nil, fmt.Errorf("parse bcheck dsl: metadata.name is required")
	}
	return bc, nil
}

func parseDSLReportIssue(lines []string, idx *int) BCheckReportIssue {
	ri := BCheckReportIssue{Severity: "info", Confidence: "tentative"}
	*idx++
	for *idx < len(lines) {
		trimmed := strings.TrimSpace(lines[*idx])
		if trimmed == "" || strings.HasPrefix(trimmed, "#") {
			*idx++
			continue
		}
		if trimmed == "end if" || strings.HasPrefix(trimmed, "if ") ||
			strings.HasPrefix(trimmed, "send request") || strings.HasPrefix(trimmed, "report issue") {
			break
		}
		k, v, ok := strings.Cut(trimmed, ":")
		if !ok {
			break
		}
		val := unquoteDSL(strings.TrimSpace(v))
		switch strings.TrimSpace(k) {
		case "name":
			ri.Name = val
		case "severity":
			ri.Severity = val
		case "confidence":
			ri.Confidence = val
		case "detail":
			ri.Detail = val
		case "remediation":
			if val != "" {
				if ri.Detail != "" {
					ri.Detail += " Remediation: " + val
				} else {
					ri.Detail = val
				}
			}
		default:
			return ri
		}
		*idx++
	}
	return ri
}

func unquoteDSL(s string) string {
	s = strings.TrimSpace(s)
	if len(s) >= 2 && ((s[0] == '"' && s[len(s)-1] == '"') || (s[0] == '\'' && s[len(s)-1] == '\'')) {
		return s[1 : len(s)-1]
	}
	return s
}
