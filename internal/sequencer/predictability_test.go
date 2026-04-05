package sequencer

import (
	"testing"
)

func TestPredictabilitySequentialIntegers(t *testing.T) {
	tokens := []string{"100", "101", "102", "103", "104"}
	r := AnalyzePredictability(tokens)
	if r.Pattern != "sequential" {
		t.Errorf("Expected sequential, got %s", r.Pattern)
	}
	if r.Confidence < 0.8 {
		t.Errorf("Expected high confidence, got %f", r.Confidence)
	}
	if len(r.NextTokens) != 5 {
		t.Fatalf("Expected 5 predictions, got %d", len(r.NextTokens))
	}
	if r.NextTokens[0] != "105" {
		t.Errorf("Expected 105, got %s", r.NextTokens[0])
	}
}

func TestPredictabilitySequentialStep2(t *testing.T) {
	tokens := []string{"10", "12", "14", "16", "18"}
	r := AnalyzePredictability(tokens)
	if r.Pattern != "sequential" {
		t.Errorf("Expected sequential, got %s", r.Pattern)
	}
	if r.NextTokens[0] != "20" {
		t.Errorf("Expected 20, got %s", r.NextTokens[0])
	}
}

func TestPredictabilityHexSequential(t *testing.T) {
	tokens := []string{"00ff", "0100", "0101", "0102", "0103"}
	r := AnalyzePredictability(tokens)
	if r.Pattern != "hex_sequential" {
		t.Errorf("Expected hex_sequential, got %s", r.Pattern)
	}
	if len(r.NextTokens) < 1 {
		t.Fatal("Expected predictions")
	}
}

func TestPredictabilityTimestamp(t *testing.T) {
	// Simulated timestamps ~1s apart
	tokens := []string{"1700000000", "1700000001", "1700000002", "1700000003"}
	r := AnalyzePredictability(tokens)
	// Should detect as sequential (which is correct — sequential integers that happen to be timestamps)
	if r.Pattern != "sequential" && r.Pattern != "timestamp" {
		t.Errorf("Expected sequential or timestamp, got %s", r.Pattern)
	}
}

func TestPredictabilityRandom(t *testing.T) {
	tokens := []string{"a8f3c2", "7b1d9e", "4e6f0a", "c3d5b8", "1f2e4d"}
	r := AnalyzePredictability(tokens)
	if r.Pattern != "unknown" {
		t.Errorf("Expected unknown for random tokens, got %s", r.Pattern)
	}
}

func TestPredictabilityTooFew(t *testing.T) {
	tokens := []string{"100", "101"}
	r := AnalyzePredictability(tokens)
	if r.Pattern != "unknown" {
		t.Errorf("Expected unknown for too few tokens, got %s", r.Pattern)
	}
}

func TestPredictabilityNonNumeric(t *testing.T) {
	tokens := []string{"abc", "def", "ghi", "jkl"}
	r := AnalyzePredictability(tokens)
	if r.Pattern != "unknown" {
		t.Errorf("Expected unknown for non-numeric tokens, got %s", r.Pattern)
	}
}
