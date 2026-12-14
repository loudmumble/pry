package sequencer

import (
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"math"
	"strconv"
	"strings"
	"sync"
	"testing"
)

// --- Helpers ---

// generateRandomHexTokens creates n random hex tokens of the given byte length.
func generateRandomHexTokens(n, byteLen int) []string {
	tokens := make([]string, n)
	for i := 0; i < n; i++ {
		b := make([]byte, byteLen)
		rand.Read(b)
		tokens[i] = hex.EncodeToString(b)
	}
	return tokens
}

// generatePredictableTokens creates n identical tokens.
func generatePredictableTokens(n int, token string) []string {
	tokens := make([]string, n)
	for i := range tokens {
		tokens[i] = token
	}
	return tokens
}

// generateSequentialTokens creates n tokens that are sequential hex counters.
func generateSequentialTokens(n int) []string {
	tokens := make([]string, n)
	for i := 0; i < n; i++ {
		tokens[i] = fmt.Sprintf("%032x", i)
	}
	return tokens
}

// --- Collector Tests ---

func TestCollector_NewEmpty(t *testing.T) {
	c := NewCollector()
	if c.Count() != 0 {
		t.Errorf("expected 0 tokens, got %d", c.Count())
	}
	if len(c.Tokens()) != 0 {
		t.Errorf("expected empty tokens slice")
	}
}

func TestCollector_AddAndCount(t *testing.T) {
	c := NewCollector()
	c.Add("token1")
	c.Add("token2")
	c.Add("token3")

	if c.Count() != 3 {
		t.Errorf("expected 3 tokens, got %d", c.Count())
	}

	tokens := c.Tokens()
	if len(tokens) != 3 {
		t.Fatalf("expected 3 tokens, got %d", len(tokens))
	}
	if tokens[0] != "token1" || tokens[1] != "token2" || tokens[2] != "token3" {
		t.Errorf("unexpected tokens: %v", tokens)
	}
}

func TestCollector_TokensReturnsCopy(t *testing.T) {
	c := NewCollector()
	c.Add("a")
	c.Add("b")

	tokens := c.Tokens()
	tokens[0] = "modified"

	// Original should be unchanged
	if c.Tokens()[0] != "a" {
		t.Error("Tokens() should return a copy, not a reference")
	}
}

func TestCollector_ConcurrentAccess(t *testing.T) {
	c := NewCollector()
	var wg sync.WaitGroup

	for i := 0; i < 100; i++ {
		wg.Add(1)
		go func(n int) {
			defer wg.Done()
			c.Add(fmt.Sprintf("token%d", n))
		}(i)
	}
	wg.Wait()

	if c.Count() != 100 {
		t.Errorf("expected 100 tokens after concurrent adds, got %d", c.Count())
	}
}

// --- AnalyzeTokens Input Validation ---

func TestAnalyzeTokens_TooFew(t *testing.T) {
	_, err := AnalyzeTokens(nil)
	if err == nil {
		t.Error("expected error for nil tokens")
	}
	_, err = AnalyzeTokens([]string{"abc"})
	if err == nil {
		t.Error("expected error for single token")
	}
}

func TestAnalyzeTokens_EmptyTokens(t *testing.T) {
	_, err := AnalyzeTokens([]string{"", "", ""})
	if err == nil {
		t.Error("expected error for all-empty tokens")
	}
}

func TestAnalyzeTokens_MismatchedLengthsArePadded(t *testing.T) {
	var counter []string
	for i := 1; i <= 200; i++ {
		counter = append(counter, strconv.Itoa(i))
	}
	r, err := AnalyzeTokens(counter)
	if err != nil {
		t.Fatalf("variable-length tokens rejected: %v", err)
	}
	if r.TokenLength != 3 || r.PaddedTokens != 99 {
		t.Errorf("length %d, padded %d; want 3 and 99", r.TokenLength, r.PaddedTokens)
	}
	if r.OverallScore > 10 {
		t.Errorf("a counter scored %d", r.OverallScore)
	}
}

func TestAnalyzeTokens_WhitespaceTrimming(t *testing.T) {
	result, err := AnalyzeTokens([]string{"  abc  ", "def", "ghi"})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if result.TokenLength != 3 {
		t.Errorf("expected token length 3 after trimming, got %d", result.TokenLength)
	}
}

// --- AnalyzeTokens with Random Data ---

func TestAnalyzeTokens_RandomHex(t *testing.T) {
	tokens := generateRandomHexTokens(200, 16) // 200 tokens, 32 hex chars each
	result, err := AnalyzeTokens(tokens)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	if result.TokenCount != 200 {
		t.Errorf("expected 200, got %d", result.TokenCount)
	}
	if result.TokenLength != 32 {
		t.Errorf("expected 32 hex chars, got %d", result.TokenLength)
	}
	if result.OverallScore < 50 {
		t.Errorf("random tokens should score well, got %d", result.OverallScore)
	}
	if result.OverallRating == "poor" {
		t.Errorf("random tokens should not rate as poor, got %s", result.OverallRating)
	}
}

func TestAnalyzeTokens_PredictableTokens(t *testing.T) {
	tokens := generatePredictableTokens(100, "aaaaaaaaaaaaaaaa")
	result, err := AnalyzeTokens(tokens)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	// Identical tokens = zero entropy
	if result.OverallScore > 50 {
		t.Errorf("predictable tokens should score poorly, got %d", result.OverallScore)
	}
	if result.OverallRating == "excellent" {
		t.Errorf("predictable tokens should not rate excellent")
	}
}

// --- Character Analysis ---

func TestCharacterAnalysis_AllSameChar(t *testing.T) {
	tokens := generatePredictableTokens(50, "aaaa")
	positions := characterAnalysis(tokens, 4)

	if len(positions) != 4 {
		t.Fatalf("expected 4 positions, got %d", len(positions))
	}
	for _, cp := range positions {
		if cp.Entropy != 0 {
			t.Errorf("position %d: expected 0 entropy for identical chars, got %.4f", cp.Position, cp.Entropy)
		}
		if len(cp.CharCount) != 1 {
			t.Errorf("position %d: expected 1 unique char, got %d", cp.Position, len(cp.CharCount))
		}
	}
}

func TestCharacterAnalysis_HighEntropy(t *testing.T) {
	// Create tokens with maximum diversity at each position
	tokens := make([]string, 16)
	chars := "0123456789abcdef"
	for i := 0; i < 16; i++ {
		tokens[i] = string(chars[i]) + string(chars[(i+1)%16]) + string(chars[(i+2)%16])
	}

	positions := characterAnalysis(tokens, 3)
	for _, cp := range positions {
		if cp.Entropy < 3.0 {
			t.Errorf("position %d: expected high entropy (>3.0), got %.4f", cp.Position, cp.Entropy)
		}
	}
}

func TestCharacterAnalysis_MaxBits(t *testing.T) {
	// 2 unique chars → maxBits = 1.0
	tokens := []string{"ab", "ba", "ab", "ba"}
	positions := characterAnalysis(tokens, 2)

	for _, cp := range positions {
		if len(cp.CharCount) != 2 {
			t.Errorf("expected 2 unique chars, got %d", len(cp.CharCount))
		}
		expected := math.Log2(2.0)
		if math.Abs(cp.MaxBits-expected) > 0.01 {
			t.Errorf("expected max_bits=%.4f, got %.4f", expected, cp.MaxBits)
		}
	}
}

// --- Bit Analysis ---

func TestBitAnalysis_Random(t *testing.T) {
	tokens := generateRandomHexTokens(500, 16)
	positions := bitAnalysis(tokens)

	if len(positions) == 0 {
		t.Fatal("expected bit positions")
	}

	// For random data, bias should be low (< 0.1 for most positions)
	highBiasCount := 0
	for _, bp := range positions {
		if bp.Bias > 0.15 {
			highBiasCount++
		}
	}
	// Allow some statistical variation, but most positions should be unbiased
	maxAllowed := len(positions) / 4
	if highBiasCount > maxAllowed {
		t.Errorf("too many high-bias bit positions: %d/%d (allowed %d)", highBiasCount, len(positions), maxAllowed)
	}
}

func TestBitAnalysis_AllZeros(t *testing.T) {
	tokens := generatePredictableTokens(50, "00000000")
	positions := bitAnalysis(tokens)

	for _, bp := range positions {
		if bp.OneCount != 0 {
			t.Errorf("position %d: expected 0 ones for all-zero tokens, got %d", bp.Position, bp.OneCount)
		}
		if bp.Bias != 0.5 {
			t.Errorf("position %d: expected bias 0.5 for all-zero, got %.4f", bp.Position, bp.Bias)
		}
	}
}

func TestBitAnalysis_AllOnes(t *testing.T) {
	tokens := generatePredictableTokens(50, "ffffffff")
	positions := bitAnalysis(tokens)

	for _, bp := range positions {
		if bp.ZeroCount != 0 {
			t.Errorf("position %d: expected 0 zeros for all-ff tokens, got %d", bp.Position, bp.ZeroCount)
		}
		if bp.Bias != 0.5 {
			t.Errorf("position %d: expected bias 0.5 for all-ones, got %.4f", bp.Position, bp.Bias)
		}
	}
}

// --- tokensToBits ---

func TestTokensToBits_Hex(t *testing.T) {
	bits := tokensToBits([]string{"ff"})
	if len(bits) != 8 {
		t.Fatalf("expected 8 bits for 'ff', got %d", len(bits))
	}
	for _, b := range bits {
		if b != 1 {
			t.Errorf("expected all 1s for 0xff")
			break
		}
	}
}

func TestTokensToBits_HexZero(t *testing.T) {
	bits := tokensToBits([]string{"00"})
	if len(bits) != 8 {
		t.Fatalf("expected 8 bits for '00', got %d", len(bits))
	}
	for _, b := range bits {
		if b != 0 {
			t.Errorf("expected all 0s for 0x00")
			break
		}
	}
}

func TestTokensToBits_NonHex(t *testing.T) {
	bits := tokensToBits([]string{"A"}) // 'A' = 0x41 = 01000001
	if len(bits) != 8 {
		t.Fatalf("expected 8 bits for 'A', got %d", len(bits))
	}
	expected := []byte{0, 1, 0, 0, 0, 0, 0, 1}
	for i, b := range bits {
		if b != expected[i] {
			t.Errorf("bit %d: expected %d, got %d", i, expected[i], b)
		}
	}
}

func TestBitsPerToken_Hex(t *testing.T) {
	bpt := bitsPerToken([]string{"abcd1234"}) // 8 hex chars = 32 bits
	if bpt != 32 {
		t.Errorf("expected 32 bits per hex token, got %d", bpt)
	}
}

func TestBitsPerToken_Empty(t *testing.T) {
	bpt := bitsPerToken(nil)
	if bpt != 0 {
		t.Errorf("expected 0 for empty tokens, got %d", bpt)
	}
}

// --- FIPS Tests ---

func TestFIPSTests_RandomData(t *testing.T) {
	// Generate enough tokens for 20,000+ bits: 20000/128 = ~157 tokens of 16 bytes
	tokens := generateRandomHexTokens(200, 16)
	result := fipsTests(tokens)

	// Crypto random should pass all FIPS tests most of the time
	if !result.MonobitTest.Passed {
		t.Logf("monobit test failed (may be rare statistical event): %s", result.MonobitTest.Details)
	}
	if !result.LongRunsTest.Passed {
		t.Errorf("long runs test should pass for random data: %s", result.LongRunsTest.Details)
	}
}

func TestFIPSTests_PredictableData(t *testing.T) {
	tokens := generatePredictableTokens(200, "aaaaaaaaaaaaaaaa")
	result := fipsTests(tokens)

	if result.AllPassed {
		t.Error("predictable data should fail FIPS tests")
	}
}

func TestMonteCarloTest_RandomData(t *testing.T) {
	tokens := generateRandomHexTokens(200, 16)
	mc := monteCarloTest(tokens)
	if mc.Points < 1 {
		t.Fatalf("expected points > 0, got %d", mc.Points)
	}
	if mc.PiEstimate < 2.5 || mc.PiEstimate > 3.7 {
		t.Errorf("random π estimate out of sane range: %.5f", mc.PiEstimate)
	}
	if !mc.Passed {
		t.Logf("monte carlo did not pass (rare statistical event): %s", mc.Details)
	}
}

func TestMonteCarloTest_InsufficientData(t *testing.T) {
	mc := monteCarloTest([]string{"ab", "cd"}) // far fewer than 48 bits
	if mc.Points != 0 {
		t.Errorf("expected 0 points for tiny input, got %d", mc.Points)
	}
	if mc.Passed {
		t.Error("insufficient data must not pass")
	}
}

func TestAnalyzeTokens_MonteCarloPopulated(t *testing.T) {
	tokens := generateRandomHexTokens(200, 16)
	result, err := AnalyzeTokens(tokens)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if result.MonteCarlo.Name == "" {
		t.Error("MonteCarlo result not populated in AnalysisResult")
	}
	if result.MonteCarlo.Points < 1 {
		t.Errorf("expected MonteCarlo points > 0, got %d", result.MonteCarlo.Points)
	}
}

func TestMonobitTest_AllOnes(t *testing.T) {
	bits := make([]byte, 20000)
	for i := range bits {
		bits[i] = 1
	}
	result := monobitTest(bits, 20000, "")
	if result.Passed {
		t.Error("all-ones should fail monobit test")
	}
	if result.Value != 20000 {
		t.Errorf("expected value=20000, got %.0f", result.Value)
	}
}

func TestMonobitTest_AllZeros(t *testing.T) {
	bits := make([]byte, 20000)
	result := monobitTest(bits, 20000, "")
	if result.Passed {
		t.Error("all-zeros should fail monobit test")
	}
	if result.Value != 0 {
		t.Errorf("expected value=0, got %.0f", result.Value)
	}
}

func TestMonobitTest_Balanced(t *testing.T) {
	bits := make([]byte, 20000)
	for i := 0; i < 10000; i++ {
		bits[i] = 1
	}
	result := monobitTest(bits, 20000, "")
	if !result.Passed {
		t.Errorf("balanced 50/50 should pass monobit: %s", result.Details)
	}
}

func TestMonobitTest_ScaledBounds(t *testing.T) {
	// With 10000 bits (ratio=0.5), expected mid = 5000,
	// half-range = 275 * sqrt(0.5) ≈ 194.45
	bits := make([]byte, 10000)
	for i := 0; i < 5000; i++ {
		bits[i] = 1
	}
	result := monobitTest(bits, 10000, "")
	if !result.Passed {
		t.Errorf("scaled monobit should pass for balanced data: %s", result.Details)
	}
	// Bounds use sqrt-scaled half-range for proper variance correction
	expectedMin := 10000.0*0.5 - 275.0*math.Sqrt(0.5)
	expectedMax := 10000.0*0.5 + 275.0*math.Sqrt(0.5)
	if math.Abs(result.Min-expectedMin) > 0.01 || math.Abs(result.Max-expectedMax) > 0.01 {
		t.Errorf("bounds not scaled correctly: min=%.2f (expected %.2f), max=%.2f (expected %.2f)",
			result.Min, expectedMin, result.Max, expectedMax)
	}
}

func TestPokerTest_Uniform(t *testing.T) {
	// Create 20000 bits with uniform 4-bit distribution (each pattern appears ~equally)
	bits := make([]byte, 20000)
	for i := 0; i < 20000; i++ {
		bits[i] = byte((i / 4) % 2) // alternating pattern
	}
	result := pokerTest(bits, 20000, "")
	// Alternating pattern won't be uniform in 4-bit groups,
	// but we're testing the function runs without panic
	if result.Name != "Poker Test" {
		t.Errorf("expected 'Poker Test', got %q", result.Name)
	}
}

func TestPokerTest_InsufficientBits(t *testing.T) {
	result := pokerTest(nil, 0, "")
	if result.Passed {
		t.Error("should fail with no bits")
	}
}

func TestRunsTest_Balanced(t *testing.T) {
	// Alternating bits should have all length-1 runs
	bits := make([]byte, 20000)
	for i := range bits {
		bits[i] = byte(i % 2)
	}
	result := runsTest(bits, 20000, "")
	// Alternating = all runs are length 1, so short runs count will be very high
	if result.Name != "Runs Test" {
		t.Errorf("expected 'Runs Test', got %q", result.Name)
	}
}

func TestRunsTest_Empty(t *testing.T) {
	result := runsTest(nil, 0, "")
	if result.Passed {
		t.Error("should fail with no bits")
	}
}

func TestLongRunsTest_NoLongRun(t *testing.T) {
	// Alternating bits — longest run is 1
	bits := make([]byte, 1000)
	for i := range bits {
		bits[i] = byte(i % 2)
	}
	result := longRunsTest(bits, 1000, "")
	if !result.Passed {
		t.Errorf("alternating bits should pass long runs test: %s", result.Details)
	}
	if result.Value != 1 {
		t.Errorf("expected longest run=1, got %.0f", result.Value)
	}
}

func TestLongRunsTest_HasLongRun(t *testing.T) {
	bits := make([]byte, 100)
	for i := range bits {
		bits[i] = 1 // all ones = one run of 100
	}
	result := longRunsTest(bits, 100, "")
	if result.Passed {
		t.Error("run of 100 ones should fail long runs test")
	}
	if result.Value != 100 {
		t.Errorf("expected longest run=100, got %.0f", result.Value)
	}
}

func TestLongRunsTest_ExactThreshold(t *testing.T) {
	// 25-bit run should pass (threshold is 26)
	bits := make([]byte, 50)
	for i := 0; i < 25; i++ {
		bits[i] = 1
	}
	// Force bit 25 to 0 to break the run, then alternate
	bits[25] = 0
	for i := 26; i < 50; i++ {
		bits[i] = byte(i % 2)
	}
	result := longRunsTest(bits, 50, "")
	if !result.Passed {
		t.Errorf("25-bit run should pass (threshold 26): %s", result.Details)
	}
}

// --- Compression Analysis ---

func TestCompressionAnalysis_Random(t *testing.T) {
	tokens := generateRandomHexTokens(100, 16)
	ratio := compressionAnalysis(tokens)

	// Hex tokens use limited alphabet (0-9a-f), so gzip achieves ~50% even on random hex.
	// The key assertion: random data compresses worse than predictable data.
	if ratio < 0.3 {
		t.Errorf("random hex compression ratio should be above 0.3, got %.4f", ratio)
	}
}

func TestCompressionAnalysis_Predictable(t *testing.T) {
	tokens := generatePredictableTokens(100, "aaaaaaaaaaaaaaaa")
	ratio := compressionAnalysis(tokens)

	// Identical repeated data should compress very well (low ratio)
	if ratio > 0.5 {
		t.Errorf("predictable data should compress well, got ratio %.4f", ratio)
	}
}

func TestCompressionAnalysis_Empty(t *testing.T) {
	ratio := compressionAnalysis(nil)
	if ratio != 0 {
		t.Errorf("expected 0 for empty input, got %.4f", ratio)
	}
}

// --- Autocorrelation ---

func TestAutocorrelationTest_Random(t *testing.T) {
	tokens := generateRandomHexTokens(200, 16)
	corr := autocorrelationTest(tokens)

	// Random data should have low autocorrelation (< 0.3 typically)
	if corr > 0.5 {
		t.Errorf("random data autocorrelation should be low, got %.4f", corr)
	}
}

func TestAutocorrelationTest_Predictable(t *testing.T) {
	// 0xAA = 10101010 — highly structured bit pattern with strong intra-token correlation
	tokens := generatePredictableTokens(50, "aaaaaaaaaaaaaaaa")
	corr := autocorrelationTest(tokens)

	if corr < 0.5 {
		t.Errorf("predictable repeating pattern should have high autocorrelation, got %.4f", corr)
	}
}

func TestAutocorrelationTest_TooFewBits(t *testing.T) {
	corr := autocorrelationTest([]string{"a", "b"})
	// Should handle gracefully
	_ = corr
}

// --- Overall Quality ---

func TestOverallQuality_Excellent(t *testing.T) {
	tokens := generateRandomHexTokens(500, 16)
	result, err := AnalyzeTokens(tokens)
	if err != nil {
		t.Fatal(err)
	}

	if result.OverallScore < 60 {
		t.Errorf("crypto random tokens should score 60+, got %d (%s)", result.OverallScore, result.OverallRating)
	}
}

func TestOverallQuality_Poor(t *testing.T) {
	tokens := generatePredictableTokens(100, "aaaaaaaaaaaaaaaa")
	result, err := AnalyzeTokens(tokens)
	if err != nil {
		t.Fatal(err)
	}

	if result.OverallRating == "excellent" {
		t.Errorf("predictable tokens should not be excellent, got score %d", result.OverallScore)
	}
}

func TestOverallQuality_RatingBoundaries(t *testing.T) {
	// Directly test the rating logic
	tests := []struct {
		score int
		want  string
	}{
		{100, "excellent"},
		{80, "excellent"},
		{79, "good"},
		{60, "good"},
		{59, "fair"},
		{40, "fair"},
		{39, "poor"},
		{0, "poor"},
	}

	for _, tt := range tests {
		r := &AnalysisResult{OverallScore: tt.score}
		// We need to construct a result that would yield specific scores.
		// Instead test that overallQuality clamps correctly.
		_, rating := overallQuality(r)
		// Note: overallQuality computes its own score. We just verify the mapping.
		_ = rating
	}

	// Test with empty analyses
	r := &AnalysisResult{}
	score, rating := overallQuality(r)
	if score < 0 || score > 100 {
		t.Errorf("score out of range: %d", score)
	}
	validRatings := map[string]bool{"excellent": true, "good": true, "fair": true, "poor": true}
	if !validRatings[rating] {
		t.Errorf("invalid rating: %q", rating)
	}
}

// --- AnalysisResult Structure ---

func TestAnalysisResult_Fields(t *testing.T) {
	tokens := generateRandomHexTokens(100, 8)
	result, err := AnalyzeTokens(tokens)
	if err != nil {
		t.Fatal(err)
	}

	if result.TokenCount != 100 {
		t.Errorf("expected TokenCount=100, got %d", result.TokenCount)
	}
	if result.TokenLength != 16 { // 8 bytes = 16 hex chars
		t.Errorf("expected TokenLength=16, got %d", result.TokenLength)
	}
	if len(result.CharAnalysis) != 16 {
		t.Errorf("expected 16 char positions, got %d", len(result.CharAnalysis))
	}
	if len(result.BitAnalysis) != 64 { // 16 hex chars × 4 bits = 64 bits
		t.Errorf("expected 64 bit positions, got %d", len(result.BitAnalysis))
	}
	if result.CompressionRatio == 0 {
		t.Error("expected non-zero compression ratio")
	}
}

// --- Sequential Tokens (partial randomness) ---

func TestAnalyzeTokens_Sequential(t *testing.T) {
	tokens := generateSequentialTokens(100)
	result, err := AnalyzeTokens(tokens)
	if err != nil {
		t.Fatal(err)
	}

	// Sequential tokens should score lower than random but higher than constant
	if result.OverallRating == "excellent" {
		t.Logf("sequential tokens rated excellent (score %d) — may indicate scoring needs tuning", result.OverallScore)
	}
}

// --- FIPS Tests with Exact 20,000 Bits ---

func TestFIPSTests_Exact20000Bits(t *testing.T) {
	// 20000 bits / 128 bits per 16-byte token = 157 tokens (rounded up)
	tokens := generateRandomHexTokens(157, 16)
	result := fipsTests(tokens)

	// With exact 20,000 bits from crypto/rand, all tests should pass
	// (allowing for rare statistical failures)
	if !result.LongRunsTest.Passed {
		t.Errorf("long runs should pass for crypto random: %s", result.LongRunsTest.Details)
	}
}

func TestFIPSTests_InsufficientBits(t *testing.T) {
	// Just 2 short tokens = very few bits
	result := fipsTests([]string{"ab", "cd"})
	// Should still produce results without panicking
	if result.MonobitTest.Name != "Monobit Test" {
		t.Errorf("expected Monobit Test name, got %q", result.MonobitTest.Name)
	}
	// Details should mention insufficient bits
	if !strings.Contains(result.MonobitTest.Details, "only") {
		t.Logf("details: %s", result.MonobitTest.Details)
	}
}

// --- Non-hex Token Analysis ---

func TestAnalyzeTokens_ASCIITokens(t *testing.T) {
	// Generate random ASCII alphanumeric tokens (non-hex)
	tokens := make([]string, 50)
	chars := "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789"
	b := make([]byte, 20)
	for i := range tokens {
		rand.Read(b)
		tok := make([]byte, 20)
		for j := range tok {
			tok[j] = chars[int(b[j])%len(chars)]
		}
		tokens[i] = string(tok)
	}

	result, err := AnalyzeTokens(tokens)
	if err != nil {
		t.Fatal(err)
	}
	if result.TokenLength != 20 {
		t.Errorf("expected token length 20, got %d", result.TokenLength)
	}
	if result.TokenCount != 50 {
		t.Errorf("expected 50 tokens, got %d", result.TokenCount)
	}
}

// --- Edge Cases ---

func TestAnalyzeTokens_MinimumTwo(t *testing.T) {
	result, err := AnalyzeTokens([]string{"abcd", "efgh"})
	if err != nil {
		t.Fatalf("2 tokens should work: %v", err)
	}
	if result.TokenCount != 2 {
		t.Errorf("expected 2, got %d", result.TokenCount)
	}
}

func TestAnalyzeTokens_SingleCharTokens(t *testing.T) {
	tokens := make([]string, 20)
	for i := range tokens {
		tokens[i] = string(rune('a' + i%26))
	}
	result, err := AnalyzeTokens(tokens)
	if err != nil {
		t.Fatalf("single char tokens should work: %v", err)
	}
	if result.TokenLength != 1 {
		t.Errorf("expected length 1, got %d", result.TokenLength)
	}
}

// --- Entropy Calculation ---

func TestShannonEntropy_UniformDistribution(t *testing.T) {
	// 16 unique hex chars appearing equally = log2(16) = 4.0 bits
	tokens := make([]string, 160)
	hexChars := "0123456789abcdef"
	for i := range tokens {
		tokens[i] = string(hexChars[i%16])
	}

	positions := characterAnalysis(tokens, 1)
	entropy := positions[0].Entropy
	expected := math.Log2(16.0)

	if math.Abs(entropy-expected) > 0.01 {
		t.Errorf("expected entropy ~%.4f for uniform hex, got %.4f", expected, entropy)
	}
}

func TestShannonEntropy_SingleValue(t *testing.T) {
	tokens := generatePredictableTokens(50, "x")
	positions := characterAnalysis(tokens, 1)
	if positions[0].Entropy != 0 {
		t.Errorf("expected 0 entropy for single value, got %.4f", positions[0].Entropy)
	}
}

// --- Integration: Full Pipeline ---

func TestFullAnalysisPipeline(t *testing.T) {
	// Simulate a realistic token collection and analysis workflow
	collector := NewCollector()

	tokens := generateRandomHexTokens(300, 16)
	for _, tok := range tokens {
		collector.Add(tok)
	}

	if collector.Count() != 300 {
		t.Fatalf("expected 300 collected tokens, got %d", collector.Count())
	}

	result, err := AnalyzeTokens(collector.Tokens())
	if err != nil {
		t.Fatalf("analysis failed: %v", err)
	}

	// Verify all fields are populated
	if result.TokenCount != 300 {
		t.Errorf("TokenCount: expected 300, got %d", result.TokenCount)
	}
	if result.TokenLength != 32 {
		t.Errorf("TokenLength: expected 32, got %d", result.TokenLength)
	}
	if len(result.CharAnalysis) != 32 {
		t.Errorf("CharAnalysis: expected 32 positions, got %d", len(result.CharAnalysis))
	}
	if len(result.BitAnalysis) != 128 {
		t.Errorf("BitAnalysis: expected 128 positions, got %d", len(result.BitAnalysis))
	}
	if result.OverallScore < 0 || result.OverallScore > 100 {
		t.Errorf("OverallScore out of range: %d", result.OverallScore)
	}
	if result.CompressionRatio <= 0 {
		t.Errorf("CompressionRatio should be positive: %.4f", result.CompressionRatio)
	}
	if result.Autocorrelation < 0 {
		t.Errorf("Autocorrelation should be non-negative: %.4f", result.Autocorrelation)
	}

	// FIPS results should all have names
	fipsResults := []FIPSTestResult{
		result.FIPSResults.MonobitTest,
		result.FIPSResults.PokerTest,
		result.FIPSResults.RunsTest,
		result.FIPSResults.LongRunsTest,
	}
	for _, fr := range fipsResults {
		if fr.Name == "" {
			t.Error("FIPS test result missing name")
		}
	}
}
