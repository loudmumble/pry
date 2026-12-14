// Package sequencer provides token randomness analysis for web security testing.
// It implements character-level entropy analysis, bit-level bias detection,
// FIPS 140-2 statistical tests, compression analysis, and autocorrelation testing.
// This is the pry equivalent of Burp Suite Pro's Sequencer tool.
package sequencer

import (
	"bytes"
	"compress/gzip"
	"encoding/hex"
	"fmt"
	"math"
	"sort"
	"strings"
	"sync"
)

// AnalysisResult holds the complete output of token randomness analysis.
type AnalysisResult struct {
	TokenCount  int `json:"token_count"`
	TokenLength int `json:"token_length"`
	// PaddedTokens counts shorter tokens left-padded with '0' to TokenLength.
	PaddedTokens     int              `json:"padded_tokens,omitempty"`
	OverallScore     int              `json:"overall_score"`
	OverallRating    string           `json:"overall_rating"`
	CharAnalysis     []CharPosition   `json:"char_analysis"`
	BitAnalysis      []BitPosition    `json:"bit_analysis"`
	FIPSResults      FIPSResult       `json:"fips_results"`
	CompressionRatio float64          `json:"compression_ratio"`
	Autocorrelation  float64          `json:"autocorrelation"`
	MonteCarlo       MonteCarloResult `json:"monte_carlo"`
	// EffectiveBits is the summed Shannon entropy of every character
	// position: roughly how many bits an attacker would have to guess.
	EffectiveBits float64 `json:"effective_entropy_bits"`
	// UniqueTokens counts distinct tokens; session tokens should never repeat.
	UniqueTokens   int                   `json:"unique_tokens"`
	Predictability *PredictabilityResult `json:"predictability"`
	// Verdict explains a score that was capped by one of the checks above.
	Verdict string `json:"verdict,omitempty"`
}

// MonteCarloResult holds the Monte Carlo π-estimation randomness test. Truly
// random data drives the estimate toward math.Pi; a large error percentage
// indicates structure or bias in the token stream.
type MonteCarloResult struct {
	Name       string  `json:"name"`
	Points     int     `json:"points"`
	PiEstimate float64 `json:"pi_estimate"`
	ErrorPct   float64 `json:"error_pct"`
	Tolerance  float64 `json:"tolerance"`
	Passed     bool    `json:"passed"`
	Details    string  `json:"details"`
}

// CharPosition holds per-position character frequency and entropy analysis.
type CharPosition struct {
	Position  int            `json:"position"`
	Entropy   float64        `json:"entropy"`
	MaxBits   float64        `json:"max_bits"`
	CharCount map[string]int `json:"char_count"`
}

// BitPosition holds per-bit bias analysis.
type BitPosition struct {
	Position  int     `json:"position"`
	ZeroCount int     `json:"zero_count"`
	OneCount  int     `json:"one_count"`
	Bias      float64 `json:"bias"` // deviation from 0.5 (0.0 = perfect, 0.5 = all same)
}

// FIPSResult holds the results of all FIPS 140-2 statistical tests.
type FIPSResult struct {
	MonobitTest  FIPSTestResult `json:"monobit_test"`
	PokerTest    FIPSTestResult `json:"poker_test"`
	RunsTest     FIPSTestResult `json:"runs_test"`
	LongRunsTest FIPSTestResult `json:"long_runs_test"`
	AllPassed    bool           `json:"all_passed"`
}

// FIPSTestResult holds the result of a single FIPS test.
type FIPSTestResult struct {
	Name    string  `json:"name"`
	Passed  bool    `json:"passed"`
	Value   float64 `json:"value"`
	Min     float64 `json:"min"`
	Max     float64 `json:"max"`
	Details string  `json:"details"`
}

// RunBounds defines the acceptable bounds for run counts in the FIPS runs test.
type RunBounds struct {
	Min int
	Max int
}

// Collector accumulates tokens for analysis.
type Collector struct {
	mu     sync.Mutex
	tokens []string
}

// NewCollector creates a new empty Collector.
func NewCollector() *Collector {
	return &Collector{}
}

// Add appends a token to the collection. Thread-safe.
func (c *Collector) Add(token string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.tokens = append(c.tokens, token)
}

// Tokens returns a copy of the collected tokens.
func (c *Collector) Tokens() []string {
	c.mu.Lock()
	defer c.mu.Unlock()
	result := make([]string, len(c.tokens))
	copy(result, c.tokens)
	return result
}

// Count returns the number of collected tokens.
func (c *Collector) Count() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return len(c.tokens)
}

// AnalyzeTokens performs complete randomness analysis on the provided tokens.
// Returns nil with an error if fewer than 2 tokens are provided.
func AnalyzeTokens(tokens []string) (*AnalysisResult, error) {
	if len(tokens) < 2 {
		return nil, fmt.Errorf("at least 2 tokens required for analysis, got %d", len(tokens))
	}

	// Normalize: trim whitespace, filter empty
	var cleaned []string
	for _, t := range tokens {
		t = strings.TrimSpace(t)
		if t != "" {
			cleaned = append(cleaned, t)
		}
	}
	if len(cleaned) < 2 {
		return nil, fmt.Errorf("at least 2 non-empty tokens required, got %d", len(cleaned))
	}

	// Tokens of different lengths (counters, unpadded numbers) are padded on
	// the left with '0' to the longest, so every character position lines up.
	// A constant pad adds no entropy, so it cannot inflate the score.
	tokenLen := 0
	for _, t := range cleaned {
		tokenLen = max(tokenLen, len(t))
	}
	padded := 0
	for i, t := range cleaned {
		if len(t) < tokenLen {
			cleaned[i] = strings.Repeat("0", tokenLen-len(t)) + t
			padded++
		}
	}

	result := &AnalysisResult{
		TokenCount:   len(cleaned),
		TokenLength:  tokenLen,
		PaddedTokens: padded,
	}

	result.CharAnalysis = characterAnalysis(cleaned, tokenLen)
	result.BitAnalysis = bitAnalysis(cleaned)
	result.FIPSResults = fipsTests(cleaned)
	result.CompressionRatio = compressionAnalysis(cleaned)
	result.Autocorrelation = autocorrelationTest(cleaned)
	result.MonteCarlo = monteCarloTest(cleaned)
	for _, cp := range result.CharAnalysis {
		result.EffectiveBits += cp.Entropy
	}
	unique := make(map[string]struct{}, len(cleaned))
	for _, t := range cleaned {
		unique[t] = struct{}{}
	}
	result.UniqueTokens = len(unique)
	result.Predictability = AnalyzePredictability(cleaned)
	result.OverallScore, result.OverallRating = overallQuality(result)

	return result, nil
}

// characterAnalysis computes per-position character frequency and Shannon entropy.
func characterAnalysis(tokens []string, tokenLen int) []CharPosition {
	positions := make([]CharPosition, tokenLen)

	for pos := 0; pos < tokenLen; pos++ {
		freq := make(map[string]int)
		for _, tok := range tokens {
			ch := string(tok[pos])
			freq[ch]++
		}

		// Shannon entropy: H = -sum(p * log2(p))
		total := float64(len(tokens))
		entropy := 0.0
		for _, count := range freq {
			p := float64(count) / total
			if p > 0 {
				entropy -= p * math.Log2(p)
			}
		}

		// Maximum possible entropy for this number of unique characters
		uniqueCount := len(freq)
		maxBits := 0.0
		if uniqueCount > 1 {
			maxBits = math.Log2(float64(uniqueCount))
		}

		positions[pos] = CharPosition{
			Position:  pos,
			Entropy:   entropy,
			MaxBits:   maxBits,
			CharCount: freq,
		}
	}

	return positions
}

// tokensToBits converts hex or ASCII tokens into a flat bit slice.
// For hex tokens, each hex char becomes 4 bits.
// For non-hex tokens, each byte becomes 8 bits.
func tokensToBits(tokens []string) []byte {
	// Detect if tokens are hex-encoded
	isHex := true
	for _, t := range tokens {
		if _, err := hex.DecodeString(t); err != nil {
			isHex = false
			break
		}
	}

	var bits []byte
	for _, tok := range tokens {
		if isHex {
			decoded, _ := hex.DecodeString(tok)
			for _, b := range decoded {
				for i := 7; i >= 0; i-- {
					bits = append(bits, (b>>uint(i))&1)
				}
			}
		} else {
			for _, b := range []byte(tok) {
				for i := 7; i >= 0; i-- {
					bits = append(bits, (b>>uint(i))&1)
				}
			}
		}
	}
	return bits
}

// bitsPerToken returns the number of bits per token based on encoding.
func bitsPerToken(tokens []string) int {
	if len(tokens) == 0 {
		return 0
	}
	tok := tokens[0]
	isHex := true
	if _, err := hex.DecodeString(tok); err != nil {
		isHex = false
	}
	if isHex {
		return len(tok) * 4 // each hex char = 4 bits
	}
	return len(tok) * 8 // each ASCII byte = 8 bits
}

// bitAnalysis computes per-bit position bias across all tokens.
func bitAnalysis(tokens []string) []BitPosition {
	bpt := bitsPerToken(tokens)
	if bpt == 0 {
		return nil
	}

	positions := make([]BitPosition, bpt)
	for i := range positions {
		positions[i].Position = i
	}

	allBits := tokensToBits(tokens)
	nTokens := len(tokens)

	for i := 0; i < nTokens; i++ {
		offset := i * bpt
		for j := 0; j < bpt; j++ {
			if offset+j >= len(allBits) {
				break
			}
			if allBits[offset+j] == 1 {
				positions[j].OneCount++
			} else {
				positions[j].ZeroCount++
			}
		}
	}

	// Compute bias: deviation from 50/50 (0.0 = perfect, 0.5 = maximally biased)
	for i := range positions {
		total := positions[i].ZeroCount + positions[i].OneCount
		if total > 0 {
			p := float64(positions[i].OneCount) / float64(total)
			positions[i].Bias = math.Abs(p - 0.5)
		}
	}

	return positions
}

// fipsTests runs the four FIPS 140-2 statistical randomness tests.
// These tests require exactly 20,000 bits. If there are more, use the first 20,000.
// If fewer, the tests still run but note the reduced sample in details.
func fipsTests(tokens []string) FIPSResult {
	allBits := tokensToBits(tokens)

	result := FIPSResult{}

	// FIPS 140-2 requires exactly 20,000 bits
	const requiredBits = 20000
	testBits := allBits
	sufficientBits := len(testBits) >= requiredBits
	if len(testBits) > requiredBits {
		testBits = testBits[:requiredBits]
	}

	bitCount := len(testBits)
	detail := ""
	if !sufficientBits {
		detail = fmt.Sprintf("only %d bits available (20000 required); results may not be statistically valid", bitCount)
	}

	result.MonobitTest = monobitTest(testBits, bitCount, detail)
	result.PokerTest = pokerTest(testBits, bitCount, detail)
	result.RunsTest = runsTest(testBits, bitCount, detail)
	result.LongRunsTest = longRunsTest(testBits, bitCount, detail)

	result.AllPassed = result.MonobitTest.Passed &&
		result.PokerTest.Passed &&
		result.RunsTest.Passed &&
		result.LongRunsTest.Passed

	return result
}

// monobitTest counts the number of 1-bits. For 20,000 bits, FIPS 140-2 requires
// the count to be between 9,725 and 10,275.
func monobitTest(bits []byte, bitCount int, baseDetail string) FIPSTestResult {
	ones := 0
	for _, b := range bits {
		if b == 1 {
			ones++
		}
	}

	// FIPS 140-2: for 20,000 bits, ones count must be in [9725, 10275].
	// For different bit counts, scale the expected value (n/2) linearly,
	// and scale the half-range by sqrt(ratio) to match standard deviation growth.
	ratio := float64(bitCount) / 20000.0
	expectedMid := 10000.0 * ratio
	halfRange := 275.0 * math.Sqrt(ratio)
	minBound := expectedMid - halfRange
	maxBound := expectedMid + halfRange

	passed := float64(ones) >= minBound && float64(ones) <= maxBound

	details := fmt.Sprintf("ones=%d, expected [%.0f, %.0f] for %d bits", ones, minBound, maxBound, bitCount)
	if baseDetail != "" {
		details = baseDetail + "; " + details
	}

	return FIPSTestResult{
		Name:    "Monobit Test",
		Passed:  passed,
		Value:   float64(ones),
		Min:     minBound,
		Max:     maxBound,
		Details: details,
	}
}

// pokerTest divides the bit stream into 4-bit segments and performs a chi-square test.
// FIPS 140-2: for 5000 4-bit segments, test statistic must be between 2.16 and 46.17.
func pokerTest(bits []byte, bitCount int, baseDetail string) FIPSTestResult {
	segmentLen := 4
	numSegments := bitCount / segmentLen

	if numSegments == 0 {
		return FIPSTestResult{
			Name:    "Poker Test",
			Passed:  false,
			Details: "insufficient bits for poker test",
		}
	}

	// Count frequency of each 4-bit pattern (0-15)
	freq := make([]int, 16)
	for i := 0; i < numSegments; i++ {
		val := 0
		for j := 0; j < segmentLen; j++ {
			idx := i*segmentLen + j
			if idx < len(bits) {
				val = (val << 1) | int(bits[idx])
			}
		}
		freq[val]++
	}

	// Chi-square: X = (16/k) * sum(f_i^2) - k
	// where k = number of segments
	k := float64(numSegments)
	sumSq := 0.0
	for _, f := range freq {
		sumSq += float64(f) * float64(f)
	}
	chi := (16.0/k)*sumSq - k

	// FIPS 140-2 specifies bounds 2.16-46.17 for the chi-squared statistic
	// with 15 degrees of freedom. These are fixed critical values that do not
	// scale with sample size — the test statistic formula already incorporates k.
	minBound := 2.16
	maxBound := 46.17

	passed := chi >= minBound && chi <= maxBound

	details := fmt.Sprintf("chi-square=%.4f, expected [%.2f, %.2f] for %d segments", chi, minBound, maxBound, numSegments)
	if numSegments < 100 {
		details = fmt.Sprintf("WARNING: only %d segments (< 100), chi-square may be unreliable; ", numSegments) + details
	}
	if baseDetail != "" {
		details = baseDetail + "; " + details
	}

	return FIPSTestResult{
		Name:    "Poker Test",
		Passed:  passed,
		Value:   chi,
		Min:     minBound,
		Max:     maxBound,
		Details: details,
	}
}

// runsTest counts consecutive runs of identical bits and checks against FIPS bounds.
// For 20,000 bits, the acceptable run counts are:
//
//	Length 1: 2,315 - 2,685
//	Length 2: 1,114 - 1,386
//	Length 3:   527 -   723
//	Length 4:   240 -   384
//	Length 5:   103 -   209
//	Length 6+:  103 -   209
func runsTest(bits []byte, bitCount int, baseDetail string) FIPSTestResult {
	if bitCount == 0 {
		return FIPSTestResult{
			Name:    "Runs Test",
			Passed:  false,
			Details: "no bits available",
		}
	}

	// FIPS 140-2 run count bounds for 20,000 bits
	fipsBounds := map[int]RunBounds{
		1: {Min: 2315, Max: 2685},
		2: {Min: 1114, Max: 1386},
		3: {Min: 527, Max: 723},
		4: {Min: 240, Max: 384},
		5: {Min: 103, Max: 209},
		6: {Min: 103, Max: 209}, // 6+ (runs of length 6 or more)
	}

	// Count runs by length, separately for 0-runs and 1-runs
	zeroRuns := make(map[int]int)
	oneRuns := make(map[int]int)

	runLen := 1
	for i := 1; i < bitCount; i++ {
		if i >= len(bits) {
			break
		}
		if bits[i] == bits[i-1] {
			runLen++
		} else {
			rl := runLen
			if rl > 6 {
				rl = 6 // bucket 6+ together
			}
			if bits[i-1] == 0 {
				zeroRuns[rl]++
			} else {
				oneRuns[rl]++
			}
			runLen = 1
		}
	}
	// Count the final run
	rl := runLen
	if rl > 6 {
		rl = 6
	}
	if len(bits) > 0 {
		if bits[len(bits)-1] == 0 {
			zeroRuns[rl]++
		} else {
			oneRuns[rl]++
		}
	}

	// FIPS 140-2 run count bounds are calibrated for exactly 20,000 bits.
	// For fewer bits, we scale expected counts proportionally (expected counts
	// DO scale linearly) but widen the bounds by sqrt(ratio) to account for
	// increased variance at smaller sample sizes.
	ratio := float64(bitCount) / 20000.0
	widening := 1.0
	if ratio < 1.0 && ratio > 0 {
		widening = math.Sqrt(1.0 / ratio)
	}

	passed := true
	var failDetails []string

	for length := 1; length <= 6; length++ {
		bounds := fipsBounds[length]
		mid := float64(bounds.Min+bounds.Max) / 2.0 * ratio
		halfRange := float64(bounds.Max-bounds.Min) / 2.0 * ratio * widening
		scaledMin := int(math.Floor(mid - halfRange))
		scaledMax := int(math.Ceil(mid + halfRange))
		if scaledMin < 0 {
			scaledMin = 0
		}

		// FIPS 140-2 requires checking zero-runs and one-runs SEPARATELY
		if zeroRuns[length] < scaledMin || zeroRuns[length] > scaledMax {
			passed = false
			failDetails = append(failDetails,
				fmt.Sprintf("run-len=%d zero-runs: count=%d, expected [%d, %d]", length, zeroRuns[length], scaledMin, scaledMax))
		}
		if oneRuns[length] < scaledMin || oneRuns[length] > scaledMax {
			passed = false
			failDetails = append(failDetails,
				fmt.Sprintf("run-len=%d one-runs: count=%d, expected [%d, %d]", length, oneRuns[length], scaledMin, scaledMax))
		}
	}

	details := "all run lengths within bounds"
	if len(failDetails) > 0 {
		details = strings.Join(failDetails, "; ")
	}
	if baseDetail != "" {
		details = baseDetail + "; " + details
	}

	// Compute a representative value (total number of runs)
	totalRuns := 0
	for _, v := range zeroRuns {
		totalRuns += v
	}
	for _, v := range oneRuns {
		totalRuns += v
	}

	return FIPSTestResult{
		Name:    "Runs Test",
		Passed:  passed,
		Value:   float64(totalRuns),
		Min:     0,
		Max:     0,
		Details: details,
	}
}

// longRunsTest checks that no run of 26 or more consecutive identical bits exists.
func longRunsTest(bits []byte, bitCount int, baseDetail string) FIPSTestResult {
	if bitCount == 0 {
		return FIPSTestResult{
			Name:    "Long Runs Test",
			Passed:  false,
			Details: "no bits available",
		}
	}

	maxRun := 1
	runLen := 1

	for i := 1; i < bitCount && i < len(bits); i++ {
		if bits[i] == bits[i-1] {
			runLen++
			if runLen > maxRun {
				maxRun = runLen
			}
		} else {
			runLen = 1
		}
	}

	// FIPS 140-2: no run of 26 or more bits
	const longRunThreshold = 26
	passed := maxRun < longRunThreshold

	details := fmt.Sprintf("longest run=%d, threshold=%d", maxRun, longRunThreshold)
	if baseDetail != "" {
		details = baseDetail + "; " + details
	}

	return FIPSTestResult{
		Name:    "Long Runs Test",
		Passed:  passed,
		Value:   float64(maxRun),
		Min:     0,
		Max:     float64(longRunThreshold - 1),
		Details: details,
	}
}

// compressionAnalysis concatenates all tokens and compresses with gzip.
// The compression ratio indicates entropy: ratio close to 1.0 = high entropy (good randomness),
// ratio significantly below 1.0 = low entropy (poor randomness/predictable patterns).
func compressionAnalysis(tokens []string) float64 {
	concatenated := strings.Join(tokens, "")
	if len(concatenated) == 0 {
		return 0
	}

	var buf bytes.Buffer
	w, err := gzip.NewWriterLevel(&buf, gzip.BestCompression)
	if err != nil {
		return 0
	}
	if _, err := w.Write([]byte(concatenated)); err != nil {
		return 0
	}
	w.Close()

	compressedSize := float64(buf.Len())
	originalSize := float64(len(concatenated))

	// Ratio > 1.0 is possible with gzip overhead on small/random data
	ratio := compressedSize / originalSize
	return ratio
}

// autocorrelationTest computes the normalized autocorrelation of the bit sequence
// across multiple lag values. Returns the average absolute correlation.
// Values close to 0 indicate good randomness; values near 1 indicate predictable patterns.
func autocorrelationTest(tokens []string) float64 {
	bits := tokensToBits(tokens)
	n := len(bits)
	if n < 10 {
		return 0
	}

	bpt := bitsPerToken(tokens)
	if bpt == 0 {
		return 0
	}

	// Build a comprehensive lag set:
	// 1. Power-of-2 lags up to half the sequence length — catches patterns at
	//    binary-aligned boundaries common in PRNGs and counter-based tokens.
	// 2. Byte-boundary lags (multiples of 8 up to bitsPerToken) — detects
	//    correlations at character/byte boundaries in hex or ASCII tokens.
	// 3. The token bit length itself — catches per-token repetition.
	seen := make(map[int]bool)
	var lags []int
	addLag := func(l int) {
		if l > 0 && l < n/2 && !seen[l] {
			seen[l] = true
			lags = append(lags, l)
		}
	}

	// Power-of-2 lags up to half sequence length
	for p := 1; p <= n/2; p *= 2 {
		addLag(p)
	}

	// Byte-boundary lags (multiples of 8 up to bitsPerToken)
	for m := 8; m <= bpt; m += 8 {
		addLag(m)
	}

	// Token bit length
	if bpt > 1 {
		addLag(bpt)
	}

	sort.Ints(lags)
	uniqueLags := lags

	if len(uniqueLags) == 0 {
		return 0
	}

	totalCorr := 0.0
	for _, lag := range uniqueLags {
		// XOR bit sequence with shifted version, count matches
		matches := 0
		comparisons := n - lag
		for i := 0; i < comparisons; i++ {
			if bits[i] == bits[i+lag] {
				matches++
			}
		}
		// Normalized correlation: deviation from expected 50%
		correlation := math.Abs(float64(matches)/float64(comparisons)-0.5) * 2.0
		totalCorr += correlation
	}

	return totalCorr / float64(len(uniqueLags))
}

// overallQuality computes an aggregate score (0-100) based on all analysis results.
// monteCarloTest estimates π using the token bit stream as a sequence of 2-D
// points in the unit square (the Monte Carlo method used by the ENT test suite).
// Each point consumes 48 bits: 24 for the X coordinate and 24 for Y. With truly
// random input the fraction of points inside the unit circle approaches π/4, so
// the estimate approaches π. A large error percentage signals non-randomness.
//
// Monte Carlo convergence is slow (standard error ≈ 1/√points), so the pass
// tolerance scales with sample size — floored so tiny samples are not failed
// spuriously and capped so it remains meaningful for large samples.
func monteCarloTest(tokens []string) MonteCarloResult {
	const bitsPerCoord = 24
	scale := float64(uint64(1) << bitsPerCoord) // 2^24
	bits := tokensToBits(tokens)

	res := MonteCarloResult{Name: "Monte Carlo π"}

	points := len(bits) / (bitsPerCoord * 2)
	if points < 1 {
		res.Details = fmt.Sprintf("insufficient data: need %d bits per point, have %d", bitsPerCoord*2, len(bits))
		return res
	}

	readCoord := func(start int) float64 {
		var v uint64
		for i := 0; i < bitsPerCoord; i++ {
			v = (v << 1) | uint64(bits[start+i])
		}
		return float64(v) / scale
	}

	inside := 0
	for p := 0; p < points; p++ {
		base := p * bitsPerCoord * 2
		x := readCoord(base)
		y := readCoord(base + bitsPerCoord)
		if x*x+y*y <= 1.0 {
			inside++
		}
	}

	est := 4.0 * float64(inside) / float64(points)
	errPct := math.Abs(est-math.Pi) / math.Pi * 100.0

	tol := 100.0 / math.Sqrt(float64(points)) // ≈ 2σ in percent
	if tol < 1.0 {
		tol = 1.0
	}
	if tol > 20.0 {
		tol = 20.0
	}

	res.Points = points
	res.PiEstimate = est
	res.ErrorPct = errPct
	res.Tolerance = tol
	res.Passed = errPct <= tol
	res.Details = fmt.Sprintf("π≈%.5f from %d points, error %.3f%% (tolerance %.3f%%)", est, points, errPct, tol)
	return res
}

func overallQuality(r *AnalysisResult) (int, string) {
	score := 100.0

	// Character entropy score (weight: 30%)
	if len(r.CharAnalysis) > 0 {
		avgEntropy := 0.0
		avgMax := 0.0
		for _, cp := range r.CharAnalysis {
			avgEntropy += cp.Entropy
			avgMax += cp.MaxBits
		}
		avgEntropy /= float64(len(r.CharAnalysis))
		avgMax /= float64(len(r.CharAnalysis))

		if avgMax > 0 {
			entropyRatio := avgEntropy / avgMax
			if entropyRatio < 1.0 {
				score -= (1.0 - entropyRatio) * 30.0
			}
		}
	}

	// Bit bias score (weight: 25%)
	if len(r.BitAnalysis) > 0 {
		avgBias := 0.0
		for _, bp := range r.BitAnalysis {
			avgBias += bp.Bias
		}
		avgBias /= float64(len(r.BitAnalysis))
		// avgBias ranges from 0 (perfect) to 0.5 (all same)
		score -= avgBias * 2.0 * 25.0
	}

	// FIPS tests (weight: 25%)
	fipsTests := []FIPSTestResult{
		r.FIPSResults.MonobitTest,
		r.FIPSResults.PokerTest,
		r.FIPSResults.RunsTest,
		r.FIPSResults.LongRunsTest,
	}
	fipsFailed := 0
	for _, ft := range fipsTests {
		if !ft.Passed {
			fipsFailed++
		}
	}
	score -= float64(fipsFailed) * (25.0 / 4.0)

	// Compression ratio score (weight: 10%)
	// Good random data should have compression ratio >= 0.9 (barely compressible)
	if r.CompressionRatio > 0 && r.CompressionRatio < 0.9 {
		score -= (0.9 - r.CompressionRatio) * 100.0 * 0.10
	}

	// Autocorrelation score (weight: 10%)
	// Good random data should have autocorrelation close to 0
	score -= r.Autocorrelation * 10.0

	// Clamp to [0, 100]
	if score < 0 {
		score = 0
	}
	if score > 100 {
		score = 100
	}

	// The statistical tests above measure how evenly characters and bits are
	// spread, which a counter or a constant can still look good on. These
	// caps make sure a guessable token is never rated better than poor.
	r.Verdict = ""
	limit := func(max float64, why string) {
		if score > max {
			score = max
			r.Verdict = why
		}
	}
	switch {
	case r.EffectiveBits == 0:
		limit(0, "every token is identical")
	case r.Predictability != nil && r.Predictability.Pattern != "unknown":
		limit(10, "tokens follow a predictable pattern ("+r.Predictability.Pattern+")")
	case r.UniqueTokens < r.TokenCount:
		limit(20, fmt.Sprintf("tokens repeat: %d distinct in %d samples", r.UniqueTokens, r.TokenCount))
	case r.EffectiveBits < 32:
		limit(39, fmt.Sprintf("only about %.0f bits of entropy, which can be brute-forced", r.EffectiveBits))
	case r.EffectiveBits < 64:
		limit(59, fmt.Sprintf("about %.0f bits of entropy; 64 or more is recommended", r.EffectiveBits))
	}

	intScore := int(math.Round(score))

	var rating string
	switch {
	case intScore >= 80:
		rating = "excellent"
	case intScore >= 60:
		rating = "good"
	case intScore >= 40:
		rating = "fair"
	default:
		rating = "poor"
	}

	return intScore, rating
}
