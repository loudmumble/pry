package proxy

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"

	"github.com/loudmumble/pry/internal/config"
	"math/rand"
	"net"
	"net/http"
	"net/url"
	"os"
	"regexp"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unicode/utf8"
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

// RecursiveGrepConfig configures recursive grep payload generation.
// Each request's response is grepped with the pattern, and the extracted
// value becomes the payload for the next request. Execution is sequential.
type RecursiveGrepConfig struct {
	Pattern      string `json:"pattern"`       // regex with capture group
	InitialValue string `json:"initial_value"` // seed value for first request (empty string if omitted)
	MaxRequests  int    `json:"max_requests"`  // maximum number of requests (0 = 100)
	Group        int    `json:"group"`         // capture group to use (0 = whole match, 1 = first group)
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
	TargetHost   string              `json:"target_host,omitempty"` // override: TCP connection target (independent of Host header)
	Processor    *PayloadProcessor   `json:"processor,omitempty"`
	Processors   []*PayloadProcessor `json:"processors,omitempty"`
	Generator    PayloadGenerator    `json:"-"`
	GrepMatches  []GrepMatch         `json:"grep_matches,omitempty"`
	GrepExtracts []GrepExtract       `json:"grep_extracts,omitempty"`
	RequestGroup []string            `json:"request_group,omitempty"`

	// Recursive grep: extract payload from previous response
	RecursiveGrep *RecursiveGrepConfig `json:"recursive_grep,omitempty"`

	// Resource pool settings
	RequestDelay    int  `json:"request_delay"`     // milliseconds between requests
	DelayIncrement  int  `json:"delay_increment"`   // ms to add per consecutive error/timeout
	RandomJitter    bool `json:"random_jitter"`      // add random 0-100% jitter to delay
	Timeout         int  `json:"timeout"`            // request timeout in ms (default 15000)
	FollowRedirects bool              `json:"follow_redirects"`
	MaxRedirects    int               `json:"max_redirects"`
	CustomHeaders   map[string]string `json:"custom_headers,omitempty"`
	VerifyTLS       bool              `json:"verify_tls,omitempty"` // when true, validate server TLS certs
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
			// GUI sends JSON {"match":"...","replace":"..."}, CLI sends "pattern/replacement"
			var matchStr, replaceStr string
			var mr struct {
				Match   string `json:"match"`
				Replace string `json:"replace"`
			}
			if json.Unmarshal([]byte(rule.Value), &mr) == nil && mr.Match != "" {
				matchStr = mr.Match
				replaceStr = mr.Replace
			} else {
				parts := strings.SplitN(rule.Value, "/", 2)
				if len(parts) == 2 {
					matchStr = parts[0]
					replaceStr = parts[1]
				}
			}
			if matchStr != "" {
				re, err := regexp.Compile(matchStr)
				if err == nil {
					result = re.ReplaceAllString(result, replaceStr)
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
	charRunes []rune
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
	g := &BruteForceGenerator{
		CharSet:   charset,
		MinLength: minLen,
		MaxLength: maxLen,
		charRunes: []rune(charset),
		curLen:    minLen,
		current:   make([]int, minLen),
	}
	return g
}

func (g *BruteForceGenerator) Next() (string, bool) {
	if g.done {
		return "", false
	}
	result := make([]rune, g.curLen)
	for i, idx := range g.current {
		result[i] = g.charRunes[idx]
	}

	// Increment indices
	carry := true
	for i := g.curLen - 1; i >= 0 && carry; i-- {
		g.current[i]++
		if g.current[i] >= len(g.charRunes) {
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

// CharSubstitutionGenerator yields original payloads plus variants with character substitutions applied.
type CharSubstitutionGenerator struct {
	BasePayloads  []string
	Substitutions map[rune]rune
	variants      []string
	index         int
	built         bool
}

// NewCharSubstitutionGenerator creates a character substitution generator.
func NewCharSubstitutionGenerator(payloads []string, subs map[rune]rune) *CharSubstitutionGenerator {
	return &CharSubstitutionGenerator{BasePayloads: payloads, Substitutions: subs}
}

func (g *CharSubstitutionGenerator) build() {
	if g.built {
		return
	}
	g.built = true
	for _, p := range g.BasePayloads {
		g.variants = append(g.variants, p)
		// Generate per-character variants: for each substitutable position,
		// produce a variant with only that single character substituted.
		runes := []rune(p)
		for i, r := range runes {
			if rep, ok := g.Substitutions[r]; ok {
				variant := make([]rune, len(runes))
				copy(variant, runes)
				variant[i] = rep
				g.variants = append(g.variants, string(variant))
			}
		}
	}
}

func (g *CharSubstitutionGenerator) Next() (string, bool) {
	g.build()
	if g.index >= len(g.variants) {
		return "", false
	}
	v := g.variants[g.index]
	g.index++
	return v, true
}

func (g *CharSubstitutionGenerator) Reset() { g.index = 0 }

// CaseModificationGenerator yields case-modified versions of base payloads.
type CaseModificationGenerator struct {
	BasePayloads []string
	Mode         string // "lower", "upper", "proper", "toggle"
	variants     []string
	index        int
	built        bool
}

// NewCaseModificationGenerator creates a case modification generator.
// When mode is "all" or empty, all four modes (lower, upper, proper, toggle) are applied
// to each payload. Otherwise only the specified single mode is applied.
func NewCaseModificationGenerator(payloads []string, mode string) *CaseModificationGenerator {
	if mode == "" {
		mode = "all"
	}
	return &CaseModificationGenerator{BasePayloads: payloads, Mode: mode}
}

// toggleCase inverts the case of every letter in s.
func toggleCase(s string) string {
	runes := []rune(s)
	for i, r := range runes {
		if r >= 'a' && r <= 'z' {
			runes[i] = r - 32
		} else if r >= 'A' && r <= 'Z' {
			runes[i] = r + 32
		}
	}
	return string(runes)
}

func (g *CaseModificationGenerator) build() {
	if g.built {
		return
	}
	g.built = true
	for _, p := range g.BasePayloads {
		if g.Mode == "all" {
			g.variants = append(g.variants, strings.ToLower(p))
			g.variants = append(g.variants, strings.ToUpper(p))
			g.variants = append(g.variants, toProperCase(p))
			g.variants = append(g.variants, toggleCase(p))
		} else {
			switch g.Mode {
			case "upper":
				g.variants = append(g.variants, strings.ToUpper(p))
			case "proper":
				g.variants = append(g.variants, toProperCase(p))
			case "toggle":
				g.variants = append(g.variants, toggleCase(p))
			default:
				g.variants = append(g.variants, strings.ToLower(p))
			}
		}
	}
}

// toProperCase capitalizes the first letter of each word.
func toProperCase(s string) string {
	prev := ' '
	return strings.Map(func(r rune) rune {
		if prev == ' ' || prev == '\t' || prev == '-' || prev == '_' {
			prev = r
			if r >= 'a' && r <= 'z' {
				return r - 32
			}
			return r
		}
		prev = r
		return r
	}, s)
}

func (g *CaseModificationGenerator) Next() (string, bool) {
	g.build()
	if g.index >= len(g.variants) {
		return "", false
	}
	v := g.variants[g.index]
	g.index++
	return v, true
}

func (g *CaseModificationGenerator) Reset() { g.index = 0 }

// RuntimeFileGenerator reads payloads lazily from a file, one line per call.
type RuntimeFileGenerator struct {
	Path    string
	file    *os.File
	scanner *bufio.Scanner
	done    bool
}

// NewRuntimeFileGenerator creates a runtime file generator.
func NewRuntimeFileGenerator(path string) *RuntimeFileGenerator {
	return &RuntimeFileGenerator{Path: path}
}

func (g *RuntimeFileGenerator) open() {
	if g.file != nil || g.done {
		return
	}
	f, err := os.Open(g.Path)
	if err != nil {
		g.done = true
		return
	}
	g.file = f
	g.scanner = bufio.NewScanner(f)
	g.scanner.Buffer(make([]byte, 1024*1024), 1024*1024)
}

func (g *RuntimeFileGenerator) Next() (string, bool) {
	g.open()
	if g.done {
		return "", false
	}
	for g.scanner.Scan() {
		line := g.scanner.Text()
		if line != "" {
			return line, true
		}
	}
	g.done = true
	if g.file != nil {
		g.file.Close()
	}
	return "", false
}

func (g *RuntimeFileGenerator) Reset() {
	if g.file != nil {
		g.file.Close()
		g.file = nil
	}
	g.scanner = nil
	g.done = false
}

// Close releases the underlying file handle. Implements io.Closer so that
// RunIntruder can clean up generators after an attack completes.
func (g *RuntimeFileGenerator) Close() error {
	if g.file != nil {
		err := g.file.Close()
		g.file = nil
		g.scanner = nil
		g.done = true
		return err
	}
	return nil
}

// CharacterFrobberGenerator takes a base string and yields variations where each byte
// is incremented by 1 one position at a time.
type CharacterFrobberGenerator struct {
	Base  string
	index int
}

// NewCharacterFrobberGenerator creates a character frobber generator.
func NewCharacterFrobberGenerator(base string) *CharacterFrobberGenerator {
	return &CharacterFrobberGenerator{Base: base}
}

func (g *CharacterFrobberGenerator) Next() (string, bool) {
	if g.index >= len(g.Base) {
		return "", false
	}
	buf := []byte(g.Base)
	buf[g.index]++
	g.index++
	return string(buf), true
}

func (g *CharacterFrobberGenerator) Reset() { g.index = 0 }

// BitFlipperGenerator takes a base value and flips each bit position to produce variants.
type BitFlipperGenerator struct {
	Base   string
	IsHex  bool // if true, Base is hex-decoded first
	data   []byte
	bitPos int
	built  bool
}

// NewBitFlipperGenerator creates a bit flipper generator. If isHex is true, base is hex-decoded first.
func NewBitFlipperGenerator(base string, isHex bool) *BitFlipperGenerator {
	return &BitFlipperGenerator{Base: base, IsHex: isHex}
}

func (g *BitFlipperGenerator) build() {
	if g.built {
		return
	}
	g.built = true
	if g.IsHex {
		decoded, err := hex.DecodeString(g.Base)
		if err != nil {
			g.data = []byte(g.Base)
		} else {
			g.data = decoded
		}
	} else {
		g.data = []byte(g.Base)
	}
}

func (g *BitFlipperGenerator) Next() (string, bool) {
	g.build()
	totalBits := len(g.data) * 8
	if g.bitPos >= totalBits {
		return "", false
	}
	flipped := make([]byte, len(g.data))
	copy(flipped, g.data)
	byteIdx := g.bitPos / 8
	bitIdx := uint(7 - g.bitPos%8)
	flipped[byteIdx] ^= 1 << bitIdx
	g.bitPos++
	if g.IsHex {
		return hex.EncodeToString(flipped), true
	}
	return string(flipped), true
}

func (g *BitFlipperGenerator) Reset() { g.bitPos = 0 }

// CustomIteratorGenerator generates the cartesian product of multiple position lists
// concatenated with separators.
type CustomIteratorGenerator struct {
	Positions  [][]string // value lists per position
	Separators []string   // separator after each position (len should be >= len(Positions)-1)
	results    []string
	index      int
	built      bool
}

// NewCustomIteratorGenerator creates a custom iterator generator.
func NewCustomIteratorGenerator(positions [][]string, separators []string) *CustomIteratorGenerator {
	return &CustomIteratorGenerator{Positions: positions, Separators: separators}
}

func (g *CustomIteratorGenerator) build() {
	if g.built {
		return
	}
	g.built = true
	if len(g.Positions) == 0 {
		return
	}
	const maxResults = 100000
	total := 1
	for _, pos := range g.Positions {
		if len(pos) == 0 {
			return
		}
		total *= len(pos)
		if total > maxResults {
			total = maxResults
			break
		}
	}
	g.results = make([]string, 0, total)
	indices := make([]int, len(g.Positions))
	for len(g.results) < maxResults {
		var sb strings.Builder
		for i, idx := range indices {
			sb.WriteString(g.Positions[i][idx])
			if i < len(indices)-1 && i < len(g.Separators) {
				sb.WriteString(g.Separators[i])
			}
		}
		g.results = append(g.results, sb.String())
		carry := true
		for j := len(indices) - 1; j >= 0 && carry; j-- {
			indices[j]++
			if indices[j] >= len(g.Positions[j]) {
				indices[j] = 0
			} else {
				carry = false
			}
		}
		if carry {
			break
		}
	}
}

func (g *CustomIteratorGenerator) Next() (string, bool) {
	g.build()
	if g.index >= len(g.results) {
		return "", false
	}
	v := g.results[g.index]
	g.index++
	return v, true
}

func (g *CustomIteratorGenerator) Reset() { g.index = 0 }

// ECBBlockShufflerGenerator takes hex ciphertext and a block size, then generates
// all permutations of block ordering. Limited to max 10 blocks.
type ECBBlockShufflerGenerator struct {
	HexCiphertext string
	BlockSize     int // in bytes
	results       []string
	index         int
	built         bool
}

// NewECBBlockShufflerGenerator creates an ECB block shuffler generator.
func NewECBBlockShufflerGenerator(hexCiphertext string, blockSize int) *ECBBlockShufflerGenerator {
	if blockSize <= 0 {
		blockSize = 16
	}
	return &ECBBlockShufflerGenerator{HexCiphertext: hexCiphertext, BlockSize: blockSize}
}

func (g *ECBBlockShufflerGenerator) build() {
	if g.built {
		return
	}
	g.built = true
	data, err := hex.DecodeString(g.HexCiphertext)
	if err != nil || len(data) < g.BlockSize {
		return
	}
	var blocks [][]byte
	for i := 0; i+g.BlockSize <= len(data) && len(blocks) < 10; i += g.BlockSize {
		block := make([]byte, g.BlockSize)
		copy(block, data[i:i+g.BlockSize])
		blocks = append(blocks, block)
	}
	if len(blocks) <= 1 {
		return
	}
	perm := make([]int, len(blocks))
	for i := range perm {
		perm[i] = i
	}
	g.ecbPermute(perm, 0, blocks)
}

func (g *ECBBlockShufflerGenerator) ecbPermute(perm []int, k int, blocks [][]byte) {
	if len(g.results) >= 100000 {
		return
	}
	if k == len(perm) {
		var buf []byte
		for _, idx := range perm {
			buf = append(buf, blocks[idx]...)
		}
		g.results = append(g.results, hex.EncodeToString(buf))
		return
	}
	for i := k; i < len(perm); i++ {
		perm[k], perm[i] = perm[i], perm[k]
		g.ecbPermute(perm, k+1, blocks)
		perm[k], perm[i] = perm[i], perm[k]
	}
}

func (g *ECBBlockShufflerGenerator) Next() (string, bool) {
	g.build()
	if g.index >= len(g.results) {
		return "", false
	}
	v := g.results[g.index]
	g.index++
	return v, true
}

func (g *ECBBlockShufflerGenerator) Reset() { g.index = 0 }

// ExtensionGeneratedGenerator is a placeholder that accepts a pre-built list of payloads
// provided by extensions at runtime.
type ExtensionGeneratedGenerator struct {
	Payloads []string
	index    int
}

// NewExtensionGeneratedGenerator creates an extension-generated generator from a pre-built list.
func NewExtensionGeneratedGenerator(payloads []string) *ExtensionGeneratedGenerator {
	return &ExtensionGeneratedGenerator{Payloads: payloads}
}

func (g *ExtensionGeneratedGenerator) Next() (string, bool) {
	if g.index >= len(g.Payloads) {
		return "", false
	}
	v := g.Payloads[g.index]
	g.index++
	return v, true
}

func (g *ExtensionGeneratedGenerator) Reset() { g.index = 0 }

// CopyOtherPayloadGenerator wraps another PayloadGenerator, yielding its values.
type CopyOtherPayloadGenerator struct {
	Source PayloadGenerator
}

// NewCopyOtherPayloadGenerator creates a generator that copies from another generator.
func NewCopyOtherPayloadGenerator(source PayloadGenerator) *CopyOtherPayloadGenerator {
	return &CopyOtherPayloadGenerator{Source: source}
}

func (g *CopyOtherPayloadGenerator) Next() (string, bool) {
	if g.Source == nil {
		return "", false
	}
	return g.Source.Next()
}

func (g *CopyOtherPayloadGenerator) Reset() {
	if g.Source != nil {
		g.Source.Reset()
	}
}

// IllegalUnicodeGenerator takes base payloads and generates overlong UTF-8 (2-byte, 3-byte),
// UTF-7, and double-URL-encoded variants for each character.
type IllegalUnicodeGenerator struct {
	BasePayloads []string
	variants     []string
	index        int
	built        bool
}

// NewIllegalUnicodeGenerator creates an illegal unicode generator.
func NewIllegalUnicodeGenerator(payloads []string) *IllegalUnicodeGenerator {
	return &IllegalUnicodeGenerator{BasePayloads: payloads}
}

func (g *IllegalUnicodeGenerator) build() {
	if g.built {
		return
	}
	g.built = true
	for _, p := range g.BasePayloads {
		g.variants = append(g.variants, p)
		g.variants = append(g.variants, illegalOverlong2(p))
		g.variants = append(g.variants, illegalOverlong3(p))
		g.variants = append(g.variants, illegalUTF7(p))
		g.variants = append(g.variants, illegalDoubleURLEncode(p))
	}
}

// illegalOverlong2 produces 2-byte overlong UTF-8 for ASCII characters.
func illegalOverlong2(s string) string {
	var buf []byte
	for _, r := range s {
		if r < 0x80 {
			buf = append(buf, byte(0xC0|((r>>6)&0x1F)), byte(0x80|(r&0x3F)))
		} else {
			var tmp [4]byte
			n := utf8.EncodeRune(tmp[:], r)
			buf = append(buf, tmp[:n]...)
		}
	}
	return string(buf)
}

// illegalOverlong3 produces 3-byte overlong UTF-8 for characters that fit in 11 bits.
func illegalOverlong3(s string) string {
	var buf []byte
	for _, r := range s {
		if r < 0x800 {
			buf = append(buf, byte(0xE0|((r>>12)&0x0F)), byte(0x80|((r>>6)&0x3F)), byte(0x80|(r&0x3F)))
		} else {
			var tmp [4]byte
			n := utf8.EncodeRune(tmp[:], r)
			buf = append(buf, tmp[:n]...)
		}
	}
	return string(buf)
}

// illegalUTF7 encodes special characters in UTF-7 style (+XXXX-).
func illegalUTF7(s string) string {
	var sb strings.Builder
	for _, r := range s {
		if r >= 0x20 && r < 0x7F && r != '+' {
			sb.WriteRune(r)
		} else {
			sb.WriteString(fmt.Sprintf("+%04X-", r))
		}
	}
	return sb.String()
}

// illegalDoubleURLEncode double-URL-encodes each byte (%25XX).
func illegalDoubleURLEncode(s string) string {
	var sb strings.Builder
	for i := 0; i < len(s); i++ {
		sb.WriteString(fmt.Sprintf("%%25%02X", s[i]))
	}
	return sb.String()
}

func (g *IllegalUnicodeGenerator) Next() (string, bool) {
	g.build()
	if g.index >= len(g.variants) {
		return "", false
	}
	v := g.variants[g.index]
	g.index++
	return v, true
}

func (g *IllegalUnicodeGenerator) Reset() { g.index = 0 }

// GrepMatch flags results where the response matches a pattern.
type GrepMatch struct {
	Pattern string `json:"pattern"`
	IsRegex bool   `json:"is_regex"`
}

// GrepExtract extracts values from responses using regex capture groups or byte offsets.
type GrepExtract struct {
	Name        string `json:"name"`         // column name for extracted value
	Pattern     string `json:"pattern"`      // regex with capture group
	Group       int    `json:"group"`        // which capture group (0 = whole match, 1 = first group)
	UseOffsets  bool   `json:"use_offsets"`  // extract by byte position instead of regex
	StartOffset int    `json:"start_offset"` // start byte position (inclusive)
	EndOffset   int    `json:"end_offset"`   // end byte position (exclusive)
}

// payloadIterator wraps a PayloadGenerator into a lazy, resumable iterator.
// This avoids materializing all payloads into memory upfront, which matters for
// generators that can produce millions of values (e.g., BruteForce, Numbers).
type payloadIterator struct {
	gen  PayloadGenerator
	done bool
}

// Next returns the next payload from the underlying generator.
// Returns ("", false) when the generator is exhausted.
func (it *payloadIterator) Next() (string, bool) {
	if it.done {
		return "", false
	}
	val, ok := it.gen.Next()
	if !ok {
		it.done = true
		return "", false
	}
	return val, true
}

// drainGenerator materializes a PayloadGenerator into a string slice.
// This is required for attack types that need random access to the payload set
// (Pitchfork, Cluster Bomb). Sniper and Battering Ram use streamDrainGenerator
// instead to avoid holding all payloads in memory simultaneously.
func drainGenerator(gen PayloadGenerator) []string {
	var payloads []string
	for {
		p, ok := gen.Next()
		if !ok {
			break
		}
		payloads = append(payloads, p)
	}
	return payloads
}

// streamDrainGenerator returns a payloadIterator for streaming consumption.
// Used by Sniper and Battering Ram attacks which iterate linearly and don't
// need random access to the full payload set. For Pitchfork and Cluster Bomb,
// use drainGenerator instead since the combination logic requires indexing into
// all payload sets simultaneously.
func streamDrainGenerator(gen PayloadGenerator) *payloadIterator {
	return &payloadIterator{gen: gen}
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

// applyGrepExtracts extracts values from response body using GrepExtract patterns or byte offsets.
func applyGrepExtracts(body string, extracts []GrepExtract) map[string]string {
	results := make(map[string]string, len(extracts))
	for _, ge := range extracts {
		if ge.UseOffsets {
			start := ge.StartOffset
			end := ge.EndOffset
			if start < 0 {
				start = 0
			}
			if end > len(body) {
				end = len(body)
			}
			if start >= end || start >= len(body) {
				results[ge.Name] = ""
			} else {
				results[ge.Name] = body[start:end]
			}
			continue
		}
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
	// Replace in reverse order to preserve byte indices.
	for i := len(positions) - 1; i >= 0; i-- {
		val := positions[i].Name
		if i < len(values) {
			val = values[i]
		}
		end := positions[i].Index + len(positions[i].FullMatch)
		result = result[:positions[i].Index] + val + result[end:]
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

// buildIntruderHeaders parses ordered header pairs from a filled HTTP template,
// preserving duplicate header names (unlike the map form returned by
// ParseHTTPTemplate, which collapses them). Custom headers override any
// same-named template header by case-insensitive key, and otherwise are
// appended. This keeps request fidelity for security testing where repeated
// headers (e.g. multiple Cookie/X-Forwarded-For lines) are meaningful.
func buildIntruderHeaders(filled string, custom map[string]string) [][2]string {
	norm := strings.ReplaceAll(filled, "\r\n", "\n")
	lines := strings.Split(norm, "\n")
	pairs := make([][2]string, 0, len(lines))
	for i := 1; i < len(lines); i++ {
		if strings.TrimSpace(lines[i]) == "" {
			break
		}
		colon := strings.Index(lines[i], ":")
		if colon > 0 {
			k := strings.TrimSpace(lines[i][:colon])
			v := strings.TrimSpace(lines[i][colon+1:])
			pairs = append(pairs, [2]string{k, v})
		}
	}
	if len(custom) == 0 {
		return pairs
	}
	override := make(map[string]string, len(custom))
	for k, v := range custom {
		override[strings.ToLower(k)] = v
	}
	seen := make(map[string]bool, len(custom))
	out := make([][2]string, 0, len(pairs)+len(custom))
	for _, p := range pairs {
		lk := strings.ToLower(p[0])
		if nv, ok := override[lk]; ok {
			if !seen[lk] {
				out = append(out, [2]string{p[0], nv})
				seen[lk] = true
			}
			continue
		}
		out = append(out, p)
	}
	for k, v := range custom {
		lk := strings.ToLower(k)
		if !seen[lk] {
			out = append(out, [2]string{k, v})
			seen[lk] = true
		}
	}
	return out
}

// applyIntruderHeaders applies ordered header pairs to an HTTP request,
// routing Host to req.Host and skipping Content-Length (Go sets it from the
// body). Header.Add preserves duplicate header names.
func applyIntruderHeaders(req *http.Request, pairs [][2]string) {
	for _, p := range pairs {
		switch strings.ToLower(p[0]) {
		case "host":
			req.Host = p[1]
		case "content-length":
			// skip; Go sets this from the body length
		default:
			req.Header.Add(p[0], p[1])
		}
	}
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

// runRecursiveGrep executes a sequential intruder attack where each payload
// is extracted from the previous response using a regex pattern. This mirrors
// Burp Suite's Recursive Grep payload type.
func runRecursiveGrep(ctx context.Context, cfg IntruderConfig, resultCh chan<- IntruderResult) error {
	positions := ExtractPositions(cfg.Template)
	if len(positions) == 0 {
		close(resultCh)
		return fmt.Errorf("no §marker§ positions found in template")
	}

	rgCfg := cfg.RecursiveGrep
	re, err := regexp.Compile(rgCfg.Pattern)
	if err != nil {
		close(resultCh)
		return fmt.Errorf("invalid recursive grep pattern: %w", err)
	}

	maxReqs := rgCfg.MaxRequests
	if maxReqs <= 0 {
		maxReqs = 100
	}

	requestTimeout := 15
	if cfg.Timeout > 0 {
		requestTimeout = cfg.Timeout / 1000
		if requestTimeout < 1 {
			requestTimeout = 1
		}
	}

	currentPayload := rgCfg.InitialValue
	group := rgCfg.Group
	if group < 0 {
		group = 0
	}

	for i := 0; i < maxReqs; i++ {
		select {
		case <-ctx.Done():
			close(resultCh)
			return ctx.Err()
		default:
		}

		if cfg.RequestDelay > 0 && i > 0 {
			delay := time.Duration(cfg.RequestDelay) * time.Millisecond
			if cfg.RandomJitter {
				jitter := rand.Int63n(int64(cfg.RequestDelay))
				delay += time.Duration(jitter) * time.Millisecond
			}
			time.Sleep(delay)
		}

		processedPayload := currentPayload
		if cfg.Processor != nil {
			processed, ok := cfg.Processor.Process(currentPayload)
			if !ok {
				break
			}
			processedPayload = processed
		}

		values := make([]string, len(positions))
		for j := range values {
			values[j] = processedPayload
		}

		filled := FillTemplate(cfg.Template, positions, values)
		method, urlStr, headers, body := ParseHTTPTemplate(filled, cfg.Scheme)

		// Target host override (same as main attack path)
		if cfg.TargetHost != "" {
			if u, err := url.Parse(urlStr); err == nil {
				u.Host = cfg.TargetHost
				urlStr = u.String()
			}
		}

		for k, v := range cfg.CustomHeaders {
			headers[k] = v
		}

		start := time.Now()
		resp, err := Repeat(RepeatRequest{
			Method:          method,
			URL:             urlStr,
			Headers:         headers,
			Body:            body,
			Timeout:         requestTimeout,
			FollowRedirects: cfg.FollowRedirects,
			MaxRedirects:    cfg.MaxRedirects,
		})
		duration := time.Since(start).Milliseconds()

		result := IntruderResult{
			ID:       i + 1,
			Payload:  currentPayload,
			Duration: duration,
			Request:  filled,
		}

		if err != nil {
			result.Error = err.Error()
			select {
			case resultCh <- result:
			case <-ctx.Done():
			}
			break
		}

		result.Status = resp.Status
		result.Length = resp.Size
		result.Response = resp.Body

		if len(cfg.GrepMatches) > 0 {
			result.GrepMatchResults = applyGrepMatches(resp.Body, cfg.GrepMatches)
		}
		if len(cfg.GrepExtracts) > 0 {
			result.Extracts = applyGrepExtracts(resp.Body, cfg.GrepExtracts)
		}

		select {
		case resultCh <- result:
		case <-ctx.Done():
			close(resultCh)
			return ctx.Err()
		}

		matches := re.FindStringSubmatch(resp.Body)
		if group >= len(matches) {
			break
		}
		nextPayload := matches[group]
		if nextPayload == "" || nextPayload == currentPayload {
			break
		}
		currentPayload = nextPayload
	}

	close(resultCh)
	return nil
}

func RunIntruder(ctx context.Context, cfg IntruderConfig, resultCh chan<- IntruderResult) error {
	// Recursive grep mode: sequential requests where each payload comes from
	// the previous response. Dispatch before normal combination-based logic.
	if cfg.RecursiveGrep != nil && cfg.RecursiveGrep.Pattern != "" {
		return runRecursiveGrep(ctx, cfg, resultCh)
	}

	positions := ExtractPositions(cfg.Template)
	if len(positions) == 0 {
		return fmt.Errorf("no §marker§ positions found in template")
	}

	// For Sniper and Battering Ram with a generator, stream payloads lazily
	// to avoid materializing the entire payload set into memory. These attack
	// types iterate linearly and don't need random access. Pitchfork and Cluster
	// Bomb require materialization because their combination logic indexes into
	// all payload sets simultaneously.
	payloads := cfg.Payloads
	if cfg.Generator != nil {
		if (cfg.AttackType == AttackSniper || cfg.AttackType == AttackBatteringRam) && len(cfg.PayloadSets) == 0 && len(cfg.PayloadFiles) == 0 {
			payloads = nil // will be streamed below
		} else {
			payloads = drainGenerator(cfg.Generator)
		}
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

	// Streaming path: Sniper/Battering Ram with a generator and no payload sets.
	// Build combinations on-the-fly from the iterator instead of pre-materializing.
	if cfg.Generator != nil && payloads == nil {
		return runStreamingIntruder(ctx, cfg, positions, resultCh)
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

	// Resource pool: timeout defaults to 15s
	requestTimeout := 15
	if cfg.Timeout > 0 {
		requestTimeout = cfg.Timeout / 1000
		if requestTimeout < 1 {
			requestTimeout = 1
		}
	}

	// Default MaxRedirects to 10 when redirects are enabled but no limit is set
	if cfg.FollowRedirects && cfg.MaxRedirects == 0 {
		cfg.MaxRedirects = 10
	}

	// Shared transport + client: reuses TCP/TLS connections across all requests.
	// InsecureSkipVerify mirrors the user's SSLVerify setting (default: skip,
	// matching standard MITM proxy behaviour for test targets).
	sharedTransport := &http.Transport{
		TLSClientConfig:     &tls.Config{InsecureSkipVerify: !cfg.VerifyTLS}, //nolint:gosec
		MaxIdleConns:        concurrency * 2,
		MaxIdleConnsPerHost: concurrency,
		IdleConnTimeout:     90 * time.Second,
		DisableKeepAlives:   false,
	}
	sharedClient := &http.Client{
		Timeout:   time.Duration(requestTimeout) * time.Second,
		Transport: sharedTransport,
		CheckRedirect: func(r *http.Request, via []*http.Request) error {
			if !cfg.FollowRedirects {
				return http.ErrUseLastResponse
			}
			if len(via) >= cfg.MaxRedirects {
				return fmt.Errorf("stopped after %d redirects", cfg.MaxRedirects)
			}
			return nil
		},
	}
	defer sharedTransport.CloseIdleConnections()

	// Consecutive error counter for delay increment
	var consecutiveErrors int64

	var wg sync.WaitGroup
	sem := make(chan struct{}, concurrency)
	// dispatchIdx is a gap-free, sequential index over non-skipped combinations,
	// assigned in this single-threaded loop. It makes each result's # column
	// deterministic and tied to combination order, independent of goroutine
	// scheduling (which previously raced on a shared counter).
	dispatchIdx := 0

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
		comboIdx := dispatchIdx
		dispatchIdx++
		select {
		case sem <- struct{}{}:
		case <-ctx.Done():
			close(resultCh)
			return ctx.Err()
		}
		wg.Add(1)
		go func(c PayloadCombination, comboIdx int) {
			defer wg.Done()
			defer func() { <-sem }()

			// Resource pool: apply request delay
			if cfg.RequestDelay > 0 {
				delay := time.Duration(cfg.RequestDelay) * time.Millisecond

				// Add delay increment based on consecutive errors
				if cfg.DelayIncrement > 0 {
					errCount := atomic.LoadInt64(&consecutiveErrors)
					delay += time.Duration(cfg.DelayIncrement*int(errCount)) * time.Millisecond
				}

				// Add random jitter: 0-100% of the base RequestDelay
				if cfg.RandomJitter {
					jitter := rand.Int63n(int64(cfg.RequestDelay))
					delay += time.Duration(jitter) * time.Millisecond
				}

				time.Sleep(delay)
			}

			for ti, tmpl := range templates {
				id := comboIdx*len(templates) + ti + 1

				tmplPositions := positions
				if tmpl != cfg.Template {
					tmplPositions = ExtractPositions(tmpl)
				}
				filled := FillTemplate(tmpl, tmplPositions, c.Values)
				method, urlStr, _, body := ParseHTTPTemplate(filled, cfg.Scheme)
				headerPairs := buildIntruderHeaders(filled, cfg.CustomHeaders)

				// Target host override: route TCP to cfg.TargetHost instead of Host header
				if cfg.TargetHost != "" {
					if u, err := url.Parse(urlStr); err == nil {
						u.Host = cfg.TargetHost
						urlStr = u.String()
					}
				}

				start := time.Now()

				// Build HTTP request using shared client (connection pooling)
				var reqBody io.Reader
				if body != "" {
					reqBody = strings.NewReader(body)
				}
				httpReq, reqErr := http.NewRequestWithContext(ctx, method, urlStr, reqBody)
				if reqErr != nil {
					result := IntruderResult{ID: id, Payload: c.Label, Duration: time.Since(start).Milliseconds(), Error: reqErr.Error(), Request: filled}
					select {
					case resultCh <- result:
					case <-ctx.Done():
						return
					}
					continue
				}
				applyIntruderHeaders(httpReq, headerPairs)

				httpResp, err := sharedClient.Do(httpReq)
				duration := time.Since(start).Milliseconds()

				result := IntruderResult{
					ID:       id,
					Payload:  c.Label,
					Duration: duration,
					Request:  filled,
				}
				if err != nil {
					result.Error = err.Error()
					atomic.AddInt64(&consecutiveErrors, 1)
				} else {
					atomic.StoreInt64(&consecutiveErrors, 0)
					respBody, _ := io.ReadAll(io.LimitReader(httpResp.Body, config.MaxBodyCaptureSize))
					httpResp.Body.Close()
					respBody = decompressBody(respBody, httpResp.Header.Get("Content-Encoding"))
					result.Status = httpResp.StatusCode
					result.Length = len(respBody)
					// Build full response with status line + headers + body
					var respBuf strings.Builder
					respBuf.WriteString(httpResp.Proto + " " + httpResp.Status + "\r\n")
					httpResp.Header.Write(&respBuf)
					respBuf.WriteString("\r\n")
					respBuf.Write(respBody)
					result.Response = respBuf.String()

					if len(cfg.GrepMatches) > 0 {
						result.GrepMatchResults = applyGrepMatches(result.Response, cfg.GrepMatches)
					}
					if len(cfg.GrepExtracts) > 0 {
						result.Extracts = applyGrepExtracts(result.Response, cfg.GrepExtracts)
					}
				}

				select {
				case resultCh <- result:
				case <-ctx.Done():
					return
				}
			}
		}(c, comboIdx)
	}

	wg.Wait()
	// Close any generators that implement io.Closer (e.g., RuntimeFileGenerator
	// holds an open file handle that must be released).
	if cfg.Generator != nil {
		if closer, ok := cfg.Generator.(io.Closer); ok {
			closer.Close()
		}
	}
	close(resultCh)
	return nil
}

// runStreamingIntruder handles Sniper and Battering Ram attacks with a streaming
// generator. Instead of materializing all payloads upfront, it pulls values lazily
// from the iterator and dispatches work as payloads arrive. This keeps memory
// usage proportional to concurrency rather than total payload count.
func runStreamingIntruder(ctx context.Context, cfg IntruderConfig, positions []IntruderPosition, resultCh chan<- IntruderResult) error {
	iter := streamDrainGenerator(cfg.Generator)

	concurrency := cfg.Concurrency
	if concurrency <= 0 {
		concurrency = 10
	}

	templates := []string{cfg.Template}
	if len(cfg.RequestGroup) > 0 {
		templates = append(templates, cfg.RequestGroup...)
	}

	requestTimeout := 15
	if cfg.Timeout > 0 {
		requestTimeout = cfg.Timeout / 1000
		if requestTimeout < 1 {
			requestTimeout = 1
		}
	}
	if cfg.FollowRedirects && cfg.MaxRedirects == 0 {
		cfg.MaxRedirects = 10
	}

	sharedTransport := &http.Transport{
		TLSClientConfig:     &tls.Config{InsecureSkipVerify: !cfg.VerifyTLS}, //nolint:gosec
		MaxIdleConns:        concurrency * 2,
		MaxIdleConnsPerHost: concurrency,
		IdleConnTimeout:     90 * time.Second,
		DisableKeepAlives:   false,
	}
	sharedClient := &http.Client{
		Timeout:   time.Duration(requestTimeout) * time.Second,
		Transport: sharedTransport,
		CheckRedirect: func(r *http.Request, via []*http.Request) error {
			if !cfg.FollowRedirects {
				return http.ErrUseLastResponse
			}
			if len(via) >= cfg.MaxRedirects {
				return fmt.Errorf("stopped after %d redirects", cfg.MaxRedirects)
			}
			return nil
		},
	}
	defer sharedTransport.CloseIdleConnections()

	var consecutiveErrors int64
	var wg sync.WaitGroup
	sem := make(chan struct{}, concurrency)
	// comboIdx is incremented in this single-threaded dispatch loop, giving each
	// result a deterministic # tied to dispatch order rather than goroutine race.
	comboIdx := 0

	dispatchCombo := func(c PayloadCombination) {
		processedValues := make([]string, len(c.Values))
		skip := false
		for i, v := range c.Values {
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
			return
		}

		c = PayloadCombination{Values: processedValues, Label: c.Label}
		ci := comboIdx
		comboIdx++
		select {
		case sem <- struct{}{}:
		case <-ctx.Done():
			return
		}
		wg.Add(1)
		go func(c PayloadCombination, comboIdx int) {
			defer wg.Done()
			defer func() { <-sem }()

			if cfg.RequestDelay > 0 {
				delay := time.Duration(cfg.RequestDelay) * time.Millisecond
				if cfg.DelayIncrement > 0 {
					errCount := atomic.LoadInt64(&consecutiveErrors)
					delay += time.Duration(cfg.DelayIncrement*int(errCount)) * time.Millisecond
				}
				if cfg.RandomJitter {
					jitter := rand.Int63n(int64(cfg.RequestDelay))
					delay += time.Duration(jitter) * time.Millisecond
				}
				time.Sleep(delay)
			}

			for ti, tmpl := range templates {
				id := comboIdx*len(templates) + ti + 1

				tmplPositions := positions
				if tmpl != cfg.Template {
					tmplPositions = ExtractPositions(tmpl)
				}
				filled := FillTemplate(tmpl, tmplPositions, c.Values)
				method, urlStr, _, body := ParseHTTPTemplate(filled, cfg.Scheme)
				headerPairs := buildIntruderHeaders(filled, cfg.CustomHeaders)

				if cfg.TargetHost != "" {
					if u, err := url.Parse(urlStr); err == nil {
						u.Host = cfg.TargetHost
						urlStr = u.String()
					}
				}

				start := time.Now()
				var reqBody io.Reader
				if body != "" {
					reqBody = strings.NewReader(body)
				}
				httpReq, reqErr := http.NewRequestWithContext(ctx, method, urlStr, reqBody)
				if reqErr != nil {
					result := IntruderResult{ID: id, Payload: c.Label, Duration: time.Since(start).Milliseconds(), Error: reqErr.Error(), Request: filled}
					select {
					case resultCh <- result:
					case <-ctx.Done():
						return
					}
					continue
				}
				applyIntruderHeaders(httpReq, headerPairs)

				httpResp, err := sharedClient.Do(httpReq)
				duration := time.Since(start).Milliseconds()

				result := IntruderResult{ID: id, Payload: c.Label, Duration: duration, Request: filled}
				if err != nil {
					result.Error = err.Error()
					atomic.AddInt64(&consecutiveErrors, 1)
				} else {
					atomic.StoreInt64(&consecutiveErrors, 0)
					respBody, _ := io.ReadAll(io.LimitReader(httpResp.Body, config.MaxBodyCaptureSize))
					httpResp.Body.Close()
					respBody = decompressBody(respBody, httpResp.Header.Get("Content-Encoding"))
					result.Status = httpResp.StatusCode
					result.Length = len(respBody)
					var respBuf strings.Builder
					respBuf.WriteString(httpResp.Proto + " " + httpResp.Status + "\r\n")
					httpResp.Header.Write(&respBuf)
					respBuf.WriteString("\r\n")
					respBuf.Write(respBody)
					result.Response = respBuf.String()
					if len(cfg.GrepMatches) > 0 {
						result.GrepMatchResults = applyGrepMatches(result.Response, cfg.GrepMatches)
					}
					if len(cfg.GrepExtracts) > 0 {
						result.Extracts = applyGrepExtracts(result.Response, cfg.GrepExtracts)
					}
				}

				select {
				case resultCh <- result:
				case <-ctx.Done():
					return
				}
			}
		}(c, ci)
	}

	// Stream payloads from iterator and build combinations on-the-fly.
	switch cfg.AttackType {
	case AttackSniper:
		for {
			payload, ok := iter.Next()
			if !ok {
				break
			}
			for posIdx := range positions {
				values := make([]string, len(positions))
				for i, p := range positions {
					if i == posIdx {
						values[i] = payload
					} else {
						values[i] = p.Name
					}
				}
				dispatchCombo(PayloadCombination{Values: values, Label: payload})
			}
		}
	case AttackBatteringRam:
		for {
			payload, ok := iter.Next()
			if !ok {
				break
			}
			values := make([]string, len(positions))
			for i := range values {
				values[i] = payload
			}
			dispatchCombo(PayloadCombination{Values: values, Label: payload})
		}
	}

	wg.Wait()
	if closer, ok := cfg.Generator.(io.Closer); ok {
		closer.Close()
	}
	close(resultCh)
	return nil
}

// ============================================================
//  TurboIntruder — high-speed attack engines
// ============================================================

// TurboEngine selects which TurboIntruder engine to use.
type TurboEngine string

const (
	TurboEnginePipeline     TurboEngine = "pipeline"
	TurboEngineRace         TurboEngine = "race"
	TurboEngineSinglePacket TurboEngine = "single_packet"
)

// TurboIntruderConfig configures a TurboIntruder attack.
type TurboIntruderConfig struct {
	Engine          TurboEngine
	RequestTemplate string   // HTTP request with § payload markers
	Payloads        []string
	TargetHost      string // host:port
	TLS             bool
	Concurrency     int // pipeline mode: number of pipelined requests per connection
}

// TurboResult holds the result of a single TurboIntruder request.
type TurboResult struct {
	Payload    string            `json:"payload"`
	StatusCode int               `json:"status_code"`
	Headers    map[string]string `json:"headers,omitempty"`
	BodyLen    int               `json:"body_len"`
	Duration   time.Duration     `json:"duration"`
	Error      string            `json:"error,omitempty"`
}

// RunTurboIntruder executes a TurboIntruder attack with the specified engine.
func RunTurboIntruder(ctx context.Context, cfg TurboIntruderConfig) ([]TurboResult, error) {
	if len(cfg.Payloads) == 0 {
		return nil, fmt.Errorf("no payloads provided")
	}
	if cfg.TargetHost == "" {
		return nil, fmt.Errorf("target host required")
	}
	if cfg.Concurrency < 1 {
		cfg.Concurrency = 50
	}

	switch cfg.Engine {
	case TurboEnginePipeline:
		return turboPipeline(ctx, cfg)
	case TurboEngineRace:
		return turboRace(ctx, cfg)
	case TurboEngineSinglePacket:
		return turboSinglePacket(ctx, cfg)
	default:
		return nil, fmt.Errorf("unknown turbo engine: %s", cfg.Engine)
	}
}

// turboPipeline sends requests without waiting for responses (HTTP pipelining).
func turboPipeline(ctx context.Context, cfg TurboIntruderConfig) ([]TurboResult, error) {
	conn, err := turboConnect(cfg)
	if err != nil {
		return nil, err
	}
	defer conn.Close()

	// Build and write all requests.
	start := time.Now()
	for _, payload := range cfg.Payloads {
		raw := buildRawRequest(cfg.RequestTemplate, payload)
		if _, err := conn.Write(raw); err != nil {
			break
		}
	}

	// Read all responses.
	results := make([]TurboResult, 0, len(cfg.Payloads))
	br := bufio.NewReader(conn)
	for i, payload := range cfg.Payloads {
		if ctx.Err() != nil {
			break
		}
		resp, err := http.ReadResponse(br, nil)
		r := TurboResult{
			Payload:  payload,
			Duration: time.Since(start) - time.Duration(i)*time.Microsecond, // approximate per-request
		}
		if err != nil {
			r.Error = err.Error()
		} else {
			r.StatusCode = resp.StatusCode
			r.Headers = turboFlattenHeaders(resp.Header)
			body, _ := io.ReadAll(io.LimitReader(resp.Body, config.MaxBodyCaptureSize))
			resp.Body.Close()
			r.BodyLen = len(body)
		}
		results = append(results, r)
	}
	return results, nil
}

// turboRace sends all requests simultaneously using parallel connections.
func turboRace(ctx context.Context, cfg TurboIntruderConfig) ([]TurboResult, error) {
	results := make([]TurboResult, len(cfg.Payloads))
	conns := make([]net.Conn, len(cfg.Payloads))
	requests := make([][]byte, len(cfg.Payloads))

	// Open all connections concurrently. Sequential setup adds latency that
	// undermines race condition testing — the whole point of this engine is
	// that all writes hit the server at the same instant.
	var setupWg sync.WaitGroup
	for i, payload := range cfg.Payloads {
		requests[i] = buildRawRequest(cfg.RequestTemplate, payload)
		setupWg.Add(1)
		go func(idx int) {
			defer setupWg.Done()
			conn, err := turboConnect(cfg)
			if err != nil {
				results[idx] = TurboResult{Payload: cfg.Payloads[idx], Error: err.Error()}
				return
			}
			conns[idx] = conn
		}(i)
	}
	setupWg.Wait()

	// Synchronization gate: release all writes at once.
	gate := make(chan struct{})
	var wg sync.WaitGroup

	for i := range cfg.Payloads {
		if conns[i] == nil {
			continue
		}
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			defer conns[idx].Close()

			<-gate // wait for release
			start := time.Now()

			if _, err := conns[idx].Write(requests[idx]); err != nil {
				results[idx] = TurboResult{Payload: cfg.Payloads[idx], Error: err.Error()}
				return
			}

			br := bufio.NewReader(conns[idx])
			resp, err := http.ReadResponse(br, nil)
			r := TurboResult{
				Payload:  cfg.Payloads[idx],
				Duration: time.Since(start),
			}
			if err != nil {
				r.Error = err.Error()
			} else {
				r.StatusCode = resp.StatusCode
				r.Headers = turboFlattenHeaders(resp.Header)
				body, _ := io.ReadAll(io.LimitReader(resp.Body, config.MaxBodyCaptureSize))
				resp.Body.Close()
				r.BodyLen = len(body)
			}
			results[idx] = r
		}(i)
	}

	// Release all goroutines simultaneously.
	close(gate)
	wg.Wait()
	return results, nil
}

// turboSinglePacket packs all requests into a single TCP write.
func turboSinglePacket(ctx context.Context, cfg TurboIntruderConfig) ([]TurboResult, error) {
	conn, err := turboConnect(cfg)
	if err != nil {
		return nil, err
	}
	defer conn.Close()

	// Build one buffer containing all requests.
	var buf bytes.Buffer
	for _, payload := range cfg.Payloads {
		buf.Write(buildRawRequest(cfg.RequestTemplate, payload))
	}

	// Single write — all requests in one TCP packet.
	start := time.Now()
	if _, err := conn.Write(buf.Bytes()); err != nil {
		return nil, fmt.Errorf("single-packet write: %w", err)
	}

	// Read all responses.
	results := make([]TurboResult, 0, len(cfg.Payloads))
	br := bufio.NewReader(conn)
	for _, payload := range cfg.Payloads {
		if ctx.Err() != nil {
			break
		}
		resp, err := http.ReadResponse(br, nil)
		r := TurboResult{
			Payload:  payload,
			Duration: time.Since(start),
		}
		if err != nil {
			r.Error = err.Error()
		} else {
			r.StatusCode = resp.StatusCode
			r.Headers = turboFlattenHeaders(resp.Header)
			body, _ := io.ReadAll(io.LimitReader(resp.Body, config.MaxBodyCaptureSize))
			resp.Body.Close()
			r.BodyLen = len(body)
		}
		results = append(results, r)
	}
	return results, nil
}

func turboConnect(cfg TurboIntruderConfig) (net.Conn, error) {
	conn, err := net.DialTimeout("tcp", cfg.TargetHost, 10*time.Second)
	if err != nil {
		return nil, fmt.Errorf("turbo dial: %w", err)
	}
	if cfg.TLS {
		host := cfg.TargetHost
		if h, _, err := net.SplitHostPort(host); err == nil {
			host = h
		}
		tlsConn := tls.Client(conn, &tls.Config{
			ServerName:         host,
			InsecureSkipVerify: true,
		})
		if err := tlsConn.Handshake(); err != nil {
			conn.Close()
			return nil, fmt.Errorf("turbo TLS: %w", err)
		}
		return tlsConn, nil
	}
	return conn, nil
}

func buildRawRequest(template, payload string) []byte {
	raw := strings.ReplaceAll(template, "§", payload)
	// Normalize line endings to CRLF for HTTP.
	raw = strings.ReplaceAll(raw, "\r\n", "\n")
	raw = strings.ReplaceAll(raw, "\n", "\r\n")
	// Only append blank line terminator if the template has no body
	// (i.e., ends right after headers). If a body is present, the template
	// already has the blank line between headers and body.
	if !strings.Contains(raw, "\r\n\r\n") {
		raw += "\r\n\r\n"
	}
	return []byte(raw)
}

// turboFlattenHeaders converts multi-value headers to single strings for TurboResult.
func turboFlattenHeaders(h http.Header) map[string]string {
	flat := make(map[string]string, len(h))
	for k, v := range h {
		flat[k] = strings.Join(v, ", ")
	}
	return flat
}
