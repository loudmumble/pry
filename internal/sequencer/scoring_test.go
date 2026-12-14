package sequencer

import (
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"strings"
	"testing"
)

// Guessable tokens must rate poor however evenly their characters spread;
// random tokens must still rate well.
func TestScoreRatesGuessableTokensPoor(t *testing.T) {
	sequential := make([]string, 500)
	for i := range sequential {
		sequential[i] = fmt.Sprintf("%03d", i+1)
	}
	constant := make([]string, 200)
	for i := range constant {
		constant[i] = "AAAAAAAA"
	}
	repeating := make([]string, 200)
	for i := range repeating {
		b := make([]byte, 16)
		rand.Read(b)
		repeating[i] = hex.EncodeToString(b)
		if i%2 == 1 {
			repeating[i] = repeating[i-1]
		}
	}
	short := make([]string, 200)
	for i := range short {
		b := make([]byte, 2)
		rand.Read(b)
		short[i] = hex.EncodeToString(b) + fmt.Sprintf("%04x", i) // 16 random bits + counter
	}

	for name, tokens := range map[string][]string{"sequential": sequential, "constant": constant, "repeating": repeating} {
		r, err := AnalyzeTokens(tokens)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if r.OverallRating != "poor" || r.OverallScore > 20 || r.Verdict == "" {
			t.Errorf("%s tokens scored %d (%s), verdict %q; want poor", name, r.OverallScore, r.OverallRating, r.Verdict)
		}
	}

	r, _ := AnalyzeTokens(short)
	if r.OverallRating != "poor" || !strings.Contains(r.Verdict, "bits") {
		t.Errorf("low-entropy tokens scored %d (%s), verdict %q; want poor for entropy", r.OverallScore, r.OverallRating, r.Verdict)
	}

	random := make([]string, 200)
	for i := range random {
		b := make([]byte, 16)
		rand.Read(b)
		random[i] = hex.EncodeToString(b)
	}
	r, _ = AnalyzeTokens(random)
	if r.OverallScore < 80 || r.Verdict != "" || r.EffectiveBits < 100 || r.UniqueTokens != 200 {
		t.Errorf("random tokens: score %d, verdict %q, bits %.1f, unique %d", r.OverallScore, r.Verdict, r.EffectiveBits, r.UniqueTokens)
	}
}
