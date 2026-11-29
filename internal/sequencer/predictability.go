package sequencer

import (
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"math/big"
	"sort"
	"strconv"
	"strings"
)

// PredictabilityResult describes whether tokens follow a predictable pattern.
type PredictabilityResult struct {
	Pattern     string   `json:"pattern"`     // "sequential", "timestamp", "hex_sequential", "base64_sequential", "unknown"
	Confidence  float64  `json:"confidence"`  // 0.0 - 1.0
	NextTokens  []string `json:"next_tokens"` // predicted next values
	Explanation string   `json:"explanation"`
}

// AnalyzePredictability checks if the tokens follow a predictable pattern.
func AnalyzePredictability(tokens []string) *PredictabilityResult {
	if len(tokens) < 3 {
		return &PredictabilityResult{
			Pattern:     "unknown",
			Confidence:  0,
			Explanation: "Need at least 3 tokens for predictability analysis",
		}
	}

	// Try each detection method in order of specificity
	if r := detectNumericSequential(tokens); r != nil {
		return r
	}
	if r := detectHexSequential(tokens); r != nil {
		return r
	}
	if r := detectTimestamp(tokens); r != nil {
		return r
	}
	if r := detectBase64Sequential(tokens); r != nil {
		return r
	}

	return &PredictabilityResult{
		Pattern:     "unknown",
		Confidence:  0,
		Explanation: "No predictable pattern detected — tokens appear random",
	}
}

// detectNumericSequential checks if tokens are incrementing/decrementing integers.
func detectNumericSequential(tokens []string) *PredictabilityResult {
	nums := make([]int64, len(tokens))
	for i, t := range tokens {
		n, err := strconv.ParseInt(strings.TrimSpace(t), 10, 64)
		if err != nil {
			return nil
		}
		nums[i] = n
	}

	// Check for constant difference
	diff := nums[1] - nums[0]
	consistent := 0
	for i := 2; i < len(nums); i++ {
		if nums[i]-nums[i-1] == diff {
			consistent++
		}
	}

	ratio := float64(consistent) / float64(len(nums)-2)
	if ratio < 0.8 {
		return nil
	}

	last := nums[len(nums)-1]
	var next []string
	for i := 1; i <= 5; i++ {
		next = append(next, strconv.FormatInt(last+diff*int64(i), 10))
	}

	return &PredictabilityResult{
		Pattern:    "sequential",
		Confidence: ratio,
		NextTokens: next,
		Explanation: fmt.Sprintf("Tokens are sequential integers with step %d (e.g., %d, %d, %d...)",
			diff, nums[0], nums[1], nums[2]),
	}
}

// detectHexSequential checks if tokens are hex-encoded incrementing values.
func detectHexSequential(tokens []string) *PredictabilityResult {
	vals := make([]*big.Int, len(tokens))
	for i, t := range tokens {
		t = strings.TrimPrefix(strings.TrimSpace(t), "0x")
		t = strings.TrimPrefix(t, "0X")
		b, err := hex.DecodeString(t)
		if err != nil || len(b) == 0 {
			return nil
		}
		vals[i] = new(big.Int).SetBytes(b)
	}

	// Check for constant difference
	diff := new(big.Int).Sub(vals[1], vals[0])
	consistent := 0
	for i := 2; i < len(vals); i++ {
		d := new(big.Int).Sub(vals[i], vals[i-1])
		if d.Cmp(diff) == 0 {
			consistent++
		}
	}

	ratio := float64(consistent) / float64(len(vals)-2)
	if ratio < 0.8 {
		return nil
	}

	hexLen := len(tokens[0])
	last := vals[len(vals)-1]
	var next []string
	for i := 1; i <= 5; i++ {
		v := new(big.Int).Add(last, new(big.Int).Mul(diff, big.NewInt(int64(i))))
		h := fmt.Sprintf("%x", v)
		for len(h) < hexLen {
			h = "0" + h
		}
		next = append(next, h)
	}

	return &PredictabilityResult{
		Pattern:     "hex_sequential",
		Confidence:  ratio,
		NextTokens:  next,
		Explanation: fmt.Sprintf("Tokens are hex-encoded sequential values with step %s", diff.String()),
	}
}

// detectTimestamp checks if tokens look like unix timestamps.
func detectTimestamp(tokens []string) *PredictabilityResult {
	nums := make([]int64, len(tokens))
	for i, t := range tokens {
		n, err := strconv.ParseInt(strings.TrimSpace(t), 10, 64)
		if err != nil {
			return nil
		}
		nums[i] = n
	}

	// Check if values are in a reasonable timestamp range (2020-2030)
	minTS := int64(1577836800) // 2020-01-01
	maxTS := int64(1893456000) // 2030-01-01

	// Try seconds
	allInRange := true
	for _, n := range nums {
		if n < minTS || n > maxTS {
			allInRange = false
			break
		}
	}

	if !allInRange {
		// Try milliseconds
		allInRange = true
		for i, n := range nums {
			ms := n / 1000
			if ms < minTS || ms > maxTS {
				allInRange = false
				break
			}
			nums[i] = ms
		}
		if !allInRange {
			return nil
		}
	}

	// Check that differences are reasonable (1ms to 1 hour)
	sorted := make([]int64, len(nums))
	copy(sorted, nums)
	sort.Slice(sorted, func(i, j int) bool { return sorted[i] < sorted[j] })

	diffs := make([]int64, len(sorted)-1)
	for i := 1; i < len(sorted); i++ {
		diffs[i-1] = sorted[i] - sorted[i-1]
	}

	// Average difference
	var sumDiff int64
	for _, d := range diffs {
		sumDiff += d
	}
	avgDiff := sumDiff / int64(len(diffs))

	if avgDiff <= 0 || avgDiff > 3600 {
		return nil
	}

	last := nums[len(nums)-1]
	var next []string
	for i := 1; i <= 5; i++ {
		next = append(next, strconv.FormatInt(last+avgDiff*int64(i), 10))
	}

	return &PredictabilityResult{
		Pattern:     "timestamp",
		Confidence:  0.7,
		NextTokens:  next,
		Explanation: fmt.Sprintf("Tokens appear to be unix timestamps with ~%ds average interval", avgDiff),
	}
}

// detectBase64Sequential checks if base64-decoded values are sequential.
func detectBase64Sequential(tokens []string) *PredictabilityResult {
	vals := make([]*big.Int, len(tokens))
	for i, t := range tokens {
		b, err := base64.StdEncoding.DecodeString(strings.TrimSpace(t))
		if err != nil {
			b, err = base64.URLEncoding.DecodeString(strings.TrimSpace(t))
			if err != nil {
				return nil
			}
		}
		if len(b) == 0 {
			return nil
		}
		vals[i] = new(big.Int).SetBytes(b)
	}

	diff := new(big.Int).Sub(vals[1], vals[0])
	if diff.Sign() == 0 {
		return nil
	}

	consistent := 0
	for i := 2; i < len(vals); i++ {
		d := new(big.Int).Sub(vals[i], vals[i-1])
		if d.Cmp(diff) == 0 {
			consistent++
		}
	}

	ratio := float64(consistent) / float64(len(vals)-2)
	if ratio < 0.8 {
		return nil
	}

	last := vals[len(vals)-1]
	var next []string
	for i := 1; i <= 5; i++ {
		v := new(big.Int).Add(last, new(big.Int).Mul(diff, big.NewInt(int64(i))))
		next = append(next, base64.StdEncoding.EncodeToString(v.Bytes()))
	}

	return &PredictabilityResult{
		Pattern:     "base64_sequential",
		Confidence:  ratio,
		NextTokens:  next,
		Explanation: fmt.Sprintf("Tokens are base64-encoded sequential values with step %s", diff.String()),
	}
}
