package proxy

import (
	"bufio"
	"fmt"
	"os"
	"regexp"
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
	ID               int               `json:"id"`
	Payload          string            `json:"payload"`
	Status           int               `json:"status"`
	Length           int               `json:"length"`
	Duration         int64             `json:"duration_ms"`
	Error            string            `json:"error,omitempty"`
	Request          string            `json:"request,omitempty"`
	Response         string            `json:"response,omitempty"`
	GrepMatchResults map[string]bool   `json:"grep_matches,omitempty"`
	Extracts         map[string]string `json:"extracts,omitempty"`
}

// PayloadCombination is a set of values for template positions.
type PayloadCombination struct {
	Values []string
	Label  string
}

// IntruderConfig configures an intruder attack.
type IntruderConfig struct {
	Template     string              `json:"template"`
	Payloads     []string            `json:"payloads"`
	PayloadSets  [][]string          `json:"payload_sets,omitempty"`
	PayloadFiles []string            `json:"payload_files,omitempty"`
	AttackType   AttackType          `json:"attack_type"`
	Concurrency  int                 `json:"concurrency"`
	Scheme       string              `json:"scheme,omitempty"`
	Processor    *PayloadProcessor   `json:"processor,omitempty"`
	Processors   []*PayloadProcessor `json:"processors,omitempty"`
	Generator    PayloadGenerator    `json:"-"`
	GrepMatches  []GrepMatch         `json:"grep_matches,omitempty"`
	GrepExtracts []GrepExtract       `json:"grep_extracts,omitempty"`
	RequestGroup []string            `json:"request_group,omitempty"`
}

// ProcessingRule defines a single transformation in the payload processing pipeline.
type ProcessingRule struct {
	Type  string `json:"type"`  // "prefix", "suffix", "match_replace", "encode", "decode", "hash", "skip_if_matches", "url_encode"
	Value string `json:"value"` // the parameter for the rule
}

// PayloadProcessor applies a chain of transformations to each payload before insertion.
type PayloadProcessor struct {
	Rules []ProcessingRule `json:"rules"`
}

// Process applies all rules in sequence. Returns processed payload and whether to keep it (false = skip).
func (p *PayloadProcessor) Process(payload string) (string, bool) {
	if p == nil || len(p.Rules) == 0 {
		return payload, true
	}
	result := payload
	for _, rule := range p.Rules {
		switch rule.Type {
		case "prefix":
			result = rule.Value + result
		case "suffix":
			result = result + rule.Value
		case "match_replace":
			parts := strings.SplitN(rule.Value, "/", 2)
			if len(parts) == 2 {
				re, err := regexp.Compile(parts[0])
				if err == nil {
					result = re.ReplaceAllString(result, parts[1])
				}
			}
		case "encode":
			encoded, err := Encode(result, rule.Value)
			if err == nil {
				result = encoded
			}
		case "decode":
			decoded, err := Decode(result, rule.Value)
			if err == nil {
				result = decoded
			}
		case "hash":
			hashed, err := Hash(result, rule.Value)
			if err == nil {
				result = hashed
			}
		case "skip_if_matches":
			re, err := regexp.Compile(rule.Value)
			if err == nil && re.MatchString(result) {
				return result, false
			}
		case "url_encode":
			encoded, err := Encode(result, "url")
			if err == nil {
				result = encoded
			}
		}
	}
	return result, true
}

// PayloadGenerator produces payloads programmatically as an alternative to static lists.
type PayloadGenerator interface {
	Next() (string, bool) // returns next payload and whether generator has more (false = exhausted)
	Reset()
}

// NumberGenerator generates sequential numbers with configurable format and padding.
type NumberGenerator struct {
	From      float64
	To        float64
	Step      float64
	Format    string // "decimal", "hex", "octal"
	MinLength int
	current   float64
}

// NewNumberGenerator creates a number generator.
func NewNumberGenerator(from, to, step float64, format string, minLength int) *NumberGenerator {
	if step == 0 {
		step = 1
	}
	if format == "" {
		format = "decimal"
	}
	return &NumberGenerator{From: from, To: to, Step: step, Format: format, MinLength: minLength, current: from}
}

func (g *NumberGenerator) Next() (string, bool) {
	if (g.Step > 0 && g.current > g.To) || (g.Step < 0 && g.current < g.To) {
		return "", false
	}
	val := g.current
	g.current += g.Step

	var s string
	switch g.Format {
	case "hex":
		s = fmt.Sprintf("%x", int64(val))
	case "octal":
		s = fmt.Sprintf("%o", int64(val))
	default:
		if val == float64(int64(val)) {
			s = fmt.Sprintf("%d", int64(val))
		} else {
			s = fmt.Sprintf("%g", val)
		}
	}
	for len(s) < g.MinLength {
		s = "0" + s
	}
	return s, true
}

func (g *NumberGenerator) Reset() { g.current = g.From }

// DateGenerator generates dates in a range with configurable step and format.
type DateGenerator struct {
	From    time.Time
	To      time.Time
	Step    time.Duration
	Format  string // Go time layout
	current time.Time
}

// NewDateGenerator creates a date generator.
func NewDateGenerator(from, to time.Time, step time.Duration, format string) *DateGenerator {
	if format == "" {
		format = "2006-01-02"
	}
	if step == 0 {
		step = 24 * time.Hour
	}
	return &DateGenerator{From: from, To: to, Step: step, Format: format, current: from}
}

func (g *DateGenerator) Next() (string, bool) {
	if (g.Step > 0 && g.current.After(g.To)) || (g.Step < 0 && g.current.Before(g.To)) {
		return "", false
	}
	val := g.current
	g.current = g.current.Add(g.Step)
	return val.Format(g.Format), true
}

func (g *DateGenerator) Reset() { g.current = g.From }

// BruteForceGenerator generates all combinations of a character set within length bounds.
type BruteForceGenerator struct {
	CharSet   string
	MinLength int
	MaxLength int
	current   []int
	curLen    int
	done      bool
}

// NewBruteForceGenerator creates a brute force generator.
func NewBruteForceGenerator(charset string, minLen, maxLen int) *BruteForceGenerator {
	if minLen < 1 {
		minLen = 1
	}
	if maxLen < minLen {
		maxLen = minLen
	}
	if charset == "" {
		charset = "abcdefghijklmnopqrstuvwxyz"
	}
	return &BruteForceGenerator{
		CharSet:   charset,
		MinLength: minLen,
		MaxLength: maxLen,
		curLen:    minLen,
		current:   make([]int, minLen),
	}
}

func (g *BruteForceGenerator) Next() (string, bool) {
	if g.done {
		return "", false
	}
	result := make([]byte, g.curLen)
	for i, idx := range g.current {
		result[i] = g.CharSet[idx]
	}

	// Increment indices
	carry := true
	for i := g.curLen - 1; i >= 0 && carry; i-- {
		g.current[i]++
		if g.current[i] >= len(g.CharSet) {
			g.current[i] = 0
		} else {
			carry = false
		}
	}
	if carry {
		g.curLen++
		if g.curLen > g.MaxLength {
			g.done = true
		} else {
			g.current = make([]int, g.curLen)
		}
	}
	return string(result), true
}

func (g *BruteForceGenerator) Reset() {
	g.curLen = g.MinLength
	g.current = make([]int, g.MinLength)
	g.done = false
}

// UsernameGenerator generates common username variations from first and last name.
type UsernameGenerator struct {
	First    string
	Last     string
	variants []string
	index    int
}

// NewUsernameGenerator creates a username generator.
func NewUsernameGenerator(first, last string) *UsernameGenerator {
	f := strings.ToLower(first)
	l := strings.ToLower(last)
	var variants []string
	if f != "" && l != "" {
		variants = []string{
			f + l,           // johnsmith
			f + "." + l,     // john.smith
			f + "_" + l,     // john_smith
			f[:1] + l,       // jsmith
			f[:1] + "." + l, // j.smith
			f[:1] + "_" + l, // j_smith
			l + f,           // smithjohn
			l + f[:1],       // smithj
			l + "." + f[:1], // smith.j
			l + "_" + f[:1], // smith_j
			l + "." + f,     // smith.john
			l + "_" + f,     // smith_john
			f,               // john
			l,               // smith
		}
	} else if f != "" {
		variants = []string{f}
	} else if l != "" {
		variants = []string{l}
	}
	return &UsernameGenerator{First: first, Last: last, variants: variants}
}

func (g *UsernameGenerator) Next() (string, bool) {
	if g.index >= len(g.variants) {
		return "", false
	}
	v := g.variants[g.index]
	g.index++
	return v, true
}

func (g *UsernameGenerator) Reset() { g.index = 0 }

// NullPayloadGenerator generates N empty strings for timing attacks.
type NullPayloadGenerator struct {
	Count   int
	current int
}

// NewNullPayloadGenerator creates a null payload generator.
func NewNullPayloadGenerator(count int) *NullPayloadGenerator {
	return &NullPayloadGenerator{Count: count}
}

func (g *NullPayloadGenerator) Next() (string, bool) {
	if g.current >= g.Count {
		return "", false
	}
	g.current++
	return "", true
}

func (g *NullPayloadGenerator) Reset() { g.current = 0 }

// GrepMatch flags results where the response matches a pattern.
type GrepMatch struct {
	Pattern string `json:"pattern"`
	IsRegex bool   `json:"is_regex"`
}

// GrepExtract extracts values from responses using regex capture groups.
type GrepExtract struct {
	Name    string `json:"name"`    // column name for extracted value
	Pattern string `json:"pattern"` // regex with capture group
	Group   int    `json:"group"`   // which capture group (0 = whole match, 1 = first group)
}

// drainGenerator converts a PayloadGenerator into a string slice.
func drainGenerator(gen PayloadGenerator) []string {
	var payloads []string
	for {
		p, ok := gen.Next()
		if !ok {
			break
		}
		payloads = append(payloads, p)
		if len(payloads) >= 1000000 {
			break
		}
	}
	return payloads
}

// applyGrepMatches checks response body against all GrepMatch patterns.
func applyGrepMatches(body string, matches []GrepMatch) map[string]bool {
	results := make(map[string]bool, len(matches))
	for _, gm := range matches {
		if gm.IsRegex {
			re, err := regexp.Compile(gm.Pattern)
			if err != nil {
				results[gm.Pattern] = false
				continue
			}
			results[gm.Pattern] = re.MatchString(body)
		} else {
			results[gm.Pattern] = strings.Contains(body, gm.Pattern)
		}
	}
	return results
}

// applyGrepExtracts extracts values from response body using GrepExtract patterns.
func applyGrepExtracts(body string, extracts []GrepExtract) map[string]string {
	results := make(map[string]string, len(extracts))
	for _, ge := range extracts {
		re, err := regexp.Compile(ge.Pattern)
		if err != nil {
			results[ge.Name] = ""
			continue
		}
		matches := re.FindStringSubmatch(body)
		if ge.Group < len(matches) {
			results[ge.Name] = matches[ge.Group]
		} else {
			results[ge.Name] = ""
		}
	}
	return results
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
	return GenerateCombinationsMulti(positions, [][]string{payloads}, attackType)
}

// GenerateCombinationsMulti builds payload combinations using per-position payload sets.
// For Sniper/BatteringRam only the first set is used. For Pitchfork/ClusterBomb each
// position gets its own set (cycling if fewer sets than positions).
func GenerateCombinationsMulti(positions []IntruderPosition, payloadSets [][]string, attackType AttackType) []PayloadCombination {
	if len(payloadSets) == 0 {
		return nil
	}
	switch attackType {
	case AttackSniper:
		return generateSniper(positions, payloadSets[0])
	case AttackBatteringRam:
		return generateBatteringRam(positions, payloadSets[0])
	case AttackPitchfork:
		return generatePitchforkMulti(positions, payloadSets)
	case AttackClusterBomb:
		return generateClusterBombMulti(positions, payloadSets)
	default:
		return generateSniper(positions, payloadSets[0])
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
	return generatePitchforkMulti(positions, [][]string{payloads})
}

func generatePitchforkMulti(positions []IntruderPosition, payloadSets [][]string) []PayloadCombination {
	if len(payloadSets) == 0 || len(positions) == 0 {
		return nil
	}
	minLen := len(payloadSets[0])
	for _, set := range payloadSets[1:] {
		if len(set) < minLen {
			minLen = len(set)
		}
	}
	var combos []PayloadCombination
	for i := 0; i < minLen; i++ {
		values := make([]string, len(positions))
		labels := make([]string, len(positions))
		for j := range positions {
			setIdx := j % len(payloadSets)
			values[j] = payloadSets[setIdx][i]
			labels[j] = payloadSets[setIdx][i]
		}
		combos = append(combos, PayloadCombination{
			Values: values,
			Label:  strings.Join(labels, " | "),
		})
	}
	return combos
}

func generateClusterBomb(positions []IntruderPosition, payloads []string) []PayloadCombination {
	return generateClusterBombMulti(positions, [][]string{payloads})
}

func generateClusterBombMulti(positions []IntruderPosition, payloadSets [][]string) []PayloadCombination {
	n := len(positions)
	if n == 0 || len(payloadSets) == 0 {
		return nil
	}
	total := 1
	for i := 0; i < n; i++ {
		setIdx := i % len(payloadSets)
		total *= len(payloadSets[setIdx])
	}
	combos := make([]PayloadCombination, 0, total)
	indices := make([]int, n)
	for {
		values := make([]string, n)
		labels := make([]string, n)
		for j := 0; j < n; j++ {
			setIdx := j % len(payloadSets)
			values[j] = payloadSets[setIdx][indices[j]]
			labels[j] = payloadSets[setIdx][indices[j]]
		}
		combos = append(combos, PayloadCombination{
			Values: values,
			Label:  strings.Join(labels, " | "),
		})
		carry := true
		for j := n - 1; j >= 0 && carry; j-- {
			setIdx := j % len(payloadSets)
			indices[j]++
			if indices[j] >= len(payloadSets[setIdx]) {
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
// An optional defaultScheme ("http" or "https") controls the scheme when the
// request line contains a relative path. If empty, the scheme is inferred from
// the Host header port (443 → https, everything else → http).
func ParseHTTPTemplate(template string, defaultScheme ...string) (method, rawURL string, headers map[string]string, body string) {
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
		scheme := ""
		if len(defaultScheme) > 0 && defaultScheme[0] != "" {
			scheme = defaultScheme[0]
		} else {
			// Infer from host port: 443 → https, otherwise http
			scheme = "http"
			if strings.HasSuffix(host, ":443") {
				scheme = "https"
			}
		}
		rawURL = fmt.Sprintf("%s://%s%s", scheme, host, urlPath)
	}

	return method, rawURL, headers, body
}

func streamFilePayloads(path string) ([]string, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, fmt.Errorf("open payload file: %w", err)
	}
	defer f.Close()
	var lines []string
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 1024*1024), 1024*1024)
	for sc.Scan() {
		line := sc.Text()
		if line != "" {
			lines = append(lines, line)
		}
	}
	return lines, sc.Err()
}

func RunIntruder(cfg IntruderConfig, resultCh chan<- IntruderResult) error {
	positions := ExtractPositions(cfg.Template)
	if len(positions) == 0 {
		return fmt.Errorf("no §marker§ positions found in template")
	}

	payloads := cfg.Payloads
	if cfg.Generator != nil {
		payloads = drainGenerator(cfg.Generator)
	}

	if len(cfg.PayloadFiles) > 0 {
		var fileSets [][]string
		for _, fp := range cfg.PayloadFiles {
			lines, err := streamFilePayloads(fp)
			if err != nil {
				return fmt.Errorf("payload file %s: %w", fp, err)
			}
			fileSets = append(fileSets, lines)
		}
		if len(cfg.PayloadSets) == 0 {
			cfg.PayloadSets = fileSets
		} else {
			cfg.PayloadSets = append(cfg.PayloadSets, fileSets...)
		}
	}

	payloadSets := cfg.PayloadSets
	if len(payloadSets) == 0 {
		payloadSets = [][]string{payloads}
	}

	combos := GenerateCombinationsMulti(positions, payloadSets, cfg.AttackType)

	concurrency := cfg.Concurrency
	if concurrency <= 0 {
		concurrency = 10
	}

	templates := []string{cfg.Template}
	if len(cfg.RequestGroup) > 0 {
		templates = append(templates, cfg.RequestGroup...)
	}

	var wg sync.WaitGroup
	sem := make(chan struct{}, concurrency)
	resultID := 0
	var mu sync.Mutex

	for _, combo := range combos {
		processedValues := make([]string, len(combo.Values))
		skip := false
		for i, v := range combo.Values {
			proc := cfg.Processor
			if i < len(cfg.Processors) && cfg.Processors[i] != nil {
				proc = cfg.Processors[i]
			}
			if proc != nil {
				processed, ok := proc.Process(v)
				if !ok {
					skip = true
					break
				}
				processedValues[i] = processed
			} else {
				processedValues[i] = v
			}
		}
		if skip {
			continue
		}

		c := PayloadCombination{Values: processedValues, Label: combo.Label}
		wg.Add(1)
		sem <- struct{}{}
		go func(c PayloadCombination) {
			defer wg.Done()
			defer func() { <-sem }()

			for _, tmpl := range templates {
				mu.Lock()
				resultID++
				id := resultID
				mu.Unlock()

				filled := FillTemplate(tmpl, positions, c.Values)
				method, urlStr, headers, body := ParseHTTPTemplate(filled, cfg.Scheme)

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
					Request:  filled,
				}
				if err != nil {
					result.Error = err.Error()
				} else {
					result.Status = resp.Status
					result.Length = resp.Size
					result.Response = resp.Body

					if len(cfg.GrepMatches) > 0 {
						result.GrepMatchResults = applyGrepMatches(resp.Body, cfg.GrepMatches)
					}
					if len(cfg.GrepExtracts) > 0 {
						result.Extracts = applyGrepExtracts(resp.Body, cfg.GrepExtracts)
					}
				}

				resultCh <- result
			}
		}(c)
	}

	wg.Wait()
	close(resultCh)
	return nil
}
