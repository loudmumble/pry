package proxy

import (
	"fmt"
	"strings"
	"sync"
	"time"
)

// AttackType represents an intruder attack strategy.
type AttackType string

const (
	// AttackSniper tests one position at a time.
	AttackSniper AttackType = "sniper"
	// AttackBatteringRam uses same payload in all positions.
	AttackBatteringRam AttackType = "battering_ram"
	// AttackPitchfork iterates payloads in lockstep.
	AttackPitchfork AttackType = "pitchfork"
	// AttackClusterBomb uses cartesian product of payloads.
	AttackClusterBomb AttackType = "cluster_bomb"
)

// IntruderPosition is a marked position in the template.
type IntruderPosition struct {
	FullMatch string
	Name      string
	Index     int
}

// IntruderResult is the result of a single intruder request.
type IntruderResult struct {
	ID       int    `json:"id"`
	Payload  string `json:"payload"`
	Status   int    `json:"status"`
	Length   int    `json:"length"`
	Duration int64  `json:"duration_ms"`
	Error    string `json:"error,omitempty"`
}

// PayloadCombination is a set of values for template positions.
type PayloadCombination struct {
	Values []string
	Label  string
}

// IntruderConfig configures an intruder attack.
type IntruderConfig struct {
	Template    string     `json:"template"`
	Payloads    []string   `json:"payloads"`
	AttackType  AttackType `json:"attack_type"`
	Concurrency int        `json:"concurrency"`
}

// ExtractPositions finds all section-marker positions in a template string.
// Markers use the format: §value§
func ExtractPositions(template string) []IntruderPosition {
	var positions []IntruderPosition
	i := 0
	for i < len(template) {
		start := strings.Index(template[i:], "§")
		if start == -1 {
			break
		}
		start += i
		end := strings.Index(template[start+len("§"):], "§")
		if end == -1 {
			break
		}
		end += start + len("§")
		name := template[start+len("§") : end]
		positions = append(positions, IntruderPosition{
			FullMatch: template[start : end+len("§")],
			Name:      name,
			Index:     start,
		})
		i = end + len("§")
	}
	return positions
}

// FillTemplate replaces position markers with values.
func FillTemplate(template string, positions []IntruderPosition, values []string) string {
	result := template
	// Replace in reverse order to preserve indices.
	for i := len(positions) - 1; i >= 0; i-- {
		val := positions[i].Name
		if i < len(values) {
			val = values[i]
		}
		result = strings.Replace(result, positions[i].FullMatch, val, 1)
	}
	return result
}

// GenerateCombinations builds payload combinations based on attack type.
func GenerateCombinations(positions []IntruderPosition, payloads []string, attackType AttackType) []PayloadCombination {
	switch attackType {
	case AttackSniper:
		return generateSniper(positions, payloads)
	case AttackBatteringRam:
		return generateBatteringRam(positions, payloads)
	case AttackPitchfork:
		return generatePitchfork(positions, payloads)
	case AttackClusterBomb:
		return generateClusterBomb(positions, payloads)
	default:
		return generateSniper(positions, payloads)
	}
}

func generateSniper(positions []IntruderPosition, payloads []string) []PayloadCombination {
	var combos []PayloadCombination
	for posIdx := range positions {
		for _, payload := range payloads {
			values := make([]string, len(positions))
			for i, p := range positions {
				if i == posIdx {
					values[i] = payload
				} else {
					values[i] = p.Name
				}
			}
			combos = append(combos, PayloadCombination{Values: values, Label: payload})
		}
	}
	return combos
}

func generateBatteringRam(positions []IntruderPosition, payloads []string) []PayloadCombination {
	var combos []PayloadCombination
	for _, payload := range payloads {
		values := make([]string, len(positions))
		for i := range values {
			values[i] = payload
		}
		combos = append(combos, PayloadCombination{Values: values, Label: payload})
	}
	return combos
}

func generatePitchfork(positions []IntruderPosition, payloads []string) []PayloadCombination {
	var combos []PayloadCombination
	for i := range payloads {
		values := make([]string, len(positions))
		for j := range values {
			values[j] = payloads[i]
		}
		combos = append(combos, PayloadCombination{Values: values, Label: payloads[i]})
	}
	return combos
}

func generateClusterBomb(positions []IntruderPosition, payloads []string) []PayloadCombination {
	n := len(positions)
	if n == 0 {
		return nil
	}
	// Cartesian product
	total := 1
	for i := 0; i < n; i++ {
		total *= len(payloads)
	}
	combos := make([]PayloadCombination, 0, total)
	indices := make([]int, n)
	for {
		values := make([]string, n)
		labels := make([]string, n)
		for j := 0; j < n; j++ {
			values[j] = payloads[indices[j]]
			labels[j] = payloads[indices[j]]
		}
		combos = append(combos, PayloadCombination{
			Values: values,
			Label:  strings.Join(labels, " | "),
		})
		// Increment indices
		carry := true
		for j := n - 1; j >= 0 && carry; j-- {
			indices[j]++
			if indices[j] >= len(payloads) {
				indices[j] = 0
			} else {
				carry = false
			}
		}
		if carry {
			break
		}
	}
	return combos
}

// ParseHTTPTemplate parses a raw HTTP template into method, URL, headers, body.
func ParseHTTPTemplate(template string) (method, rawURL string, headers map[string]string, body string) {
	// Remove markers
	clean := strings.ReplaceAll(template, "§", "")
	lines := strings.Split(clean, "\n")
	if len(lines) == 0 {
		return "GET", "/", nil, ""
	}

	// First line: METHOD PATH PROTO
	parts := strings.Fields(lines[0])
	method = "GET"
	if len(parts) > 0 {
		method = parts[0]
	}
	urlPath := "/"
	if len(parts) > 1 {
		urlPath = parts[1]
	}

	// Find header/body separator
	headerEnd := len(lines)
	for i := 1; i < len(lines); i++ {
		if strings.TrimSpace(lines[i]) == "" {
			headerEnd = i
			break
		}
	}

	headers = make(map[string]string)
	host := ""
	for _, hl := range lines[1:headerEnd] {
		colonIdx := strings.Index(hl, ":")
		if colonIdx > 0 {
			key := strings.TrimSpace(hl[:colonIdx])
			val := strings.TrimSpace(hl[colonIdx+1:])
			headers[strings.ToLower(key)] = val
			if strings.ToLower(key) == "host" {
				host = val
			}
		}
	}

	if headerEnd+1 < len(lines) {
		body = strings.Join(lines[headerEnd+1:], "\n")
	}

	// Build full URL
	if strings.HasPrefix(urlPath, "http") {
		rawURL = urlPath
	} else {
		rawURL = fmt.Sprintf("https://%s%s", host, urlPath)
	}

	return method, rawURL, headers, body
}

// RunIntruder executes an intruder attack and returns results.
func RunIntruder(cfg IntruderConfig, resultCh chan<- IntruderResult) error {
	positions := ExtractPositions(cfg.Template)
	if len(positions) == 0 {
		return fmt.Errorf("no §marker§ positions found in template")
	}

	combos := GenerateCombinations(positions, cfg.Payloads, cfg.AttackType)

	concurrency := cfg.Concurrency
	if concurrency <= 0 {
		concurrency = 10
	}

	var wg sync.WaitGroup
	sem := make(chan struct{}, concurrency)
	resultID := 0
	var mu sync.Mutex

	for _, combo := range combos {
		wg.Add(1)
		sem <- struct{}{}
		go func(c PayloadCombination) {
			defer wg.Done()
			defer func() { <-sem }()

			mu.Lock()
			resultID++
			id := resultID
			mu.Unlock()

			filled := FillTemplate(cfg.Template, positions, c.Values)
			method, urlStr, headers, body := ParseHTTPTemplate(filled)

			start := time.Now()
			rr := RepeatRequest{
				Method:  method,
				URL:     urlStr,
				Headers: headers,
				Body:    body,
				Timeout: 15,
			}

			resp, err := Repeat(rr)
			duration := time.Since(start).Milliseconds()

			result := IntruderResult{
				ID:       id,
				Payload:  c.Label,
				Duration: duration,
			}
			if err != nil {
				result.Error = err.Error()
			} else {
				result.Status = resp.Status
				result.Length = resp.Size
			}

			resultCh <- result
		}(combo)
	}

	wg.Wait()
	close(resultCh)
	return nil
}
