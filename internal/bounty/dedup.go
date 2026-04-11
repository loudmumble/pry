package bounty

import (
	"context"
	"strings"
)

// DuplicateCheck holds the result of a duplicate detection check.
type DuplicateCheck struct {
	IsDuplicate    bool            `json:"is_duplicate"`
	SimilarReports []ReportSummary `json:"similar_reports,omitempty"`
	Confidence     float64         `json:"confidence"` // 0.0-1.0
	Reason         string          `json:"reason,omitempty"`
}

// CheckDuplicate queries the platform for existing reports and checks if the
// new report is likely a duplicate. Prevents wasted submissions that hurt
// reputation and signal score.
func CheckDuplicate(ctx context.Context, platform Platform, report *Report) (*DuplicateCheck, error) {
	if platform == nil || report == nil {
		return &DuplicateCheck{}, nil
	}

	// Fetch existing reports for this program
	existing, err := platform.ListReports(ctx, ReportFilters{
		ProgramID: report.ProgramID,
	})
	if err != nil {
		// Can't check — proceed with caution
		return &DuplicateCheck{
			Reason: "Could not fetch existing reports: " + err.Error(),
		}, nil
	}

	result := &DuplicateCheck{}
	reportTitleLower := strings.ToLower(report.Title)
	reportVulnLower := strings.ToLower(report.VulnType)

	for _, existing := range existing {
		existingTitleLower := strings.ToLower(existing.Title)

		// Exact title match
		if existingTitleLower == reportTitleLower {
			result.IsDuplicate = true
			result.Confidence = 1.0
			result.Reason = "Exact title match with report " + existing.ReportID
			result.SimilarReports = append(result.SimilarReports, existing)
			return result, nil
		}

		// URL match — if the existing report title contains the same URL
		if report.Title != "" {
			// Extract URL from our title (format: "CheckName — URL")
			parts := strings.Split(report.Title, " — ")
			if len(parts) >= 2 {
				ourURL := strings.TrimSpace(parts[len(parts)-1])
				if ourURL != "" && strings.Contains(existingTitleLower, strings.ToLower(ourURL)) {
					result.SimilarReports = append(result.SimilarReports, existing)
					if result.Confidence < 0.8 {
						result.Confidence = 0.8
					}
				}
			}
		}

		// Vulnerability type match on same endpoint
		if reportVulnLower != "" && strings.Contains(existingTitleLower, reportVulnLower) {
			result.SimilarReports = append(result.SimilarReports, existing)
			if result.Confidence < 0.6 {
				result.Confidence = 0.6
			}
		}

		// Fuzzy title similarity (shared significant words)
		similarity := titleSimilarity(reportTitleLower, existingTitleLower)
		if similarity > 0.7 {
			result.SimilarReports = append(result.SimilarReports, existing)
			if similarity > result.Confidence {
				result.Confidence = similarity
			}
		}
	}

	if result.Confidence >= 0.8 {
		result.IsDuplicate = true
		result.Reason = "High similarity with existing reports"
	} else if len(result.SimilarReports) > 0 {
		result.Reason = "Some similar reports found — review before submitting"
	}

	return result, nil
}

// titleSimilarity calculates word-level Jaccard similarity between two titles.
func titleSimilarity(a, b string) float64 {
	wordsA := significantWords(a)
	wordsB := significantWords(b)

	if len(wordsA) == 0 || len(wordsB) == 0 {
		return 0
	}

	intersection := 0
	for w := range wordsA {
		if wordsB[w] {
			intersection++
		}
	}

	union := len(wordsA)
	for w := range wordsB {
		if !wordsA[w] {
			union++
		}
	}

	if union == 0 {
		return 0
	}
	return float64(intersection) / float64(union)
}

// significantWords extracts meaningful words from a title, filtering out
// common stop words and short tokens.
func significantWords(title string) map[string]bool {
	stopWords := map[string]bool{
		"the": true, "a": true, "an": true, "in": true, "on": true, "at": true,
		"to": true, "for": true, "of": true, "with": true, "by": true, "is": true,
		"and": true, "or": true, "not": true, "via": true, "from": true, "as": true,
	}

	words := make(map[string]bool)
	for _, w := range strings.Fields(title) {
		w = strings.Trim(w, ".,;:!?()[]{}\"'-—/\\")
		w = strings.ToLower(w)
		if len(w) > 2 && !stopWords[w] {
			words[w] = true
		}
	}
	return words
}
