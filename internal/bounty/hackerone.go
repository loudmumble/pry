package bounty

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"time"
)

// HackerOneClient implements the Platform interface for HackerOne API v1.
type HackerOneClient struct {
	apiKey   string
	username string
	client   *http.Client
	baseURL  string
}

// NewHackerOneClient creates a HackerOne API client.
func NewHackerOneClient(apiKey, username string) *HackerOneClient {
	return &HackerOneClient{
		apiKey:   apiKey,
		username: username,
		client:   &http.Client{Timeout: 30 * time.Second},
		baseURL:  "https://api.hackerone.com/v1",
	}
}

func (c *HackerOneClient) Name() string { return "hackerone" }

func (c *HackerOneClient) doRequest(ctx context.Context, method, path string, body interface{}) ([]byte, error) {
	var bodyReader io.Reader
	if body != nil {
		data, err := json.Marshal(body)
		if err != nil {
			return nil, err
		}
		bodyReader = bytes.NewReader(data)
	}

	req, err := http.NewRequestWithContext(ctx, method, c.baseURL+path, bodyReader)
	if err != nil {
		return nil, err
	}
	req.SetBasicAuth(c.username, c.apiKey)
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")

	resp, err := c.client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	respBody, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))

	if resp.StatusCode >= 400 {
		return nil, fmt.Errorf("HackerOne API %s %s: HTTP %d: %s", method, path, resp.StatusCode, string(respBody))
	}
	return respBody, nil
}

func (c *HackerOneClient) ListPrograms(ctx context.Context) ([]Program, error) {
	data, err := c.doRequest(ctx, "GET", "/hackers/programs", nil)
	if err != nil {
		return nil, err
	}

	var resp struct {
		Data []struct {
			ID         string `json:"id"`
			Attributes struct {
				Handle    string    `json:"handle"`
				Name      string    `json:"name"`
				URL       string    `json:"url"`
				State     string    `json:"state"`
				UpdatedAt time.Time `json:"updated_at"`
			} `json:"attributes"`
		} `json:"data"`
	}
	if err := json.Unmarshal(data, &resp); err != nil {
		return nil, fmt.Errorf("parse programs: %w", err)
	}

	programs := make([]Program, len(resp.Data))
	for i, d := range resp.Data {
		programs[i] = Program{
			ID:        d.Attributes.Handle,
			Name:      d.Attributes.Name,
			URL:       fmt.Sprintf("https://hackerone.com/%s", d.Attributes.Handle),
			State:     d.Attributes.State,
			UpdatedAt: d.Attributes.UpdatedAt,
		}
	}
	return programs, nil
}

func (c *HackerOneClient) GetProgram(ctx context.Context, id string) (*Program, error) {
	programs, err := c.ListPrograms(ctx)
	if err != nil {
		return nil, err
	}
	for _, p := range programs {
		if p.ID == id {
			return &p, nil
		}
	}
	return nil, fmt.Errorf("program %q not found", id)
}

func (c *HackerOneClient) GetScope(ctx context.Context, programID string) (*Scope, error) {
	path := fmt.Sprintf("/hackers/programs/%s", programID)
	data, err := c.doRequest(ctx, "GET", path, nil)
	if err != nil {
		return nil, err
	}

	var resp struct {
		Relationships struct {
			StructuredScopes struct {
				Data []struct {
					Attributes struct {
						AssetType         string `json:"asset_type"`
						AssetIdentifier   string `json:"asset_identifier"`
						MaxSeverity       string `json:"max_severity"`
						EligibleForBounty bool   `json:"eligible_for_bounty"`
					} `json:"attributes"`
				} `json:"data"`
			} `json:"structured_scopes"`
		} `json:"relationships"`
	}
	if err := json.Unmarshal(data, &resp); err != nil {
		return nil, fmt.Errorf("parse scope: %w", err)
	}

	scope := &Scope{ProgramID: programID}
	for _, s := range resp.Relationships.StructuredScopes.Data {
		scope.Assets = append(scope.Assets, Asset{
			Type:        s.Attributes.AssetType,
			Identifier:  s.Attributes.AssetIdentifier,
			MaxSeverity: s.Attributes.MaxSeverity,
			Eligible:    s.Attributes.EligibleForBounty,
		})
	}
	return scope, nil
}

func (c *HackerOneClient) SubmitReport(ctx context.Context, report *Report) (*SubmissionResult, error) {
	payload := map[string]interface{}{
		"data": map[string]interface{}{
			"type": "report",
			"attributes": map[string]interface{}{
				"team_handle":               report.ProgramID,
				"title":                     report.Title,
				"vulnerability_information": report.Description,
				"impact":                    report.Impact,
				"severity_rating":           report.Severity,
				"weakness_id":               report.VulnType,
			},
		},
	}

	data, err := c.doRequest(ctx, "POST", "/hackers/reports", payload)
	if err != nil {
		return nil, err
	}

	var resp struct {
		Data struct {
			ID         string `json:"id"`
			Attributes struct {
				Title string `json:"title"`
				State string `json:"state"`
			} `json:"attributes"`
		} `json:"data"`
	}
	if err := json.Unmarshal(data, &resp); err != nil {
		return nil, fmt.Errorf("parse submission: %w", err)
	}

	return &SubmissionResult{
		ReportID: resp.Data.ID,
		URL:      fmt.Sprintf("https://hackerone.com/reports/%s", resp.Data.ID),
		Status:   resp.Data.Attributes.State,
		Platform: "hackerone",
	}, nil
}

func (c *HackerOneClient) GetReport(ctx context.Context, reportID string) (*ReportStatus, error) {
	path := fmt.Sprintf("/hackers/reports/%s", reportID)
	data, err := c.doRequest(ctx, "GET", path, nil)
	if err != nil {
		return nil, err
	}

	var resp struct {
		Data struct {
			Attributes struct {
				State          string    `json:"state"`
				Severity       string    `json:"severity_rating"`
				BountyAmount   float64   `json:"bounty_amount"`
				LastActivityAt time.Time `json:"last_activity_at"`
			} `json:"attributes"`
		} `json:"data"`
	}
	json.Unmarshal(data, &resp)

	return &ReportStatus{
		ReportID:   reportID,
		Status:     resp.Data.Attributes.State,
		Severity:   resp.Data.Attributes.Severity,
		BountyPaid: resp.Data.Attributes.BountyAmount,
		UpdatedAt:  resp.Data.Attributes.LastActivityAt,
	}, nil
}

func (c *HackerOneClient) ListReports(ctx context.Context, filters ReportFilters) ([]ReportSummary, error) {
	path := "/hackers/reports"
	data, err := c.doRequest(ctx, "GET", path, nil)
	if err != nil {
		return nil, err
	}

	var resp struct {
		Data []struct {
			ID         string `json:"id"`
			Attributes struct {
				Title     string    `json:"title"`
				State     string    `json:"state"`
				Severity  string    `json:"severity_rating"`
				CreatedAt time.Time `json:"created_at"`
			} `json:"attributes"`
			Relationships struct {
				Program struct {
					Data struct {
						Attributes struct {
							Handle string `json:"handle"`
						} `json:"attributes"`
					} `json:"data"`
				} `json:"program"`
			} `json:"relationships"`
		} `json:"data"`
	}
	json.Unmarshal(data, &resp)

	var summaries []ReportSummary
	for _, d := range resp.Data {
		s := ReportSummary{
			ReportID:  d.ID,
			Title:     d.Attributes.Title,
			Status:    d.Attributes.State,
			Severity:  d.Attributes.Severity,
			Platform:  "hackerone",
			ProgramID: d.Relationships.Program.Data.Attributes.Handle,
			CreatedAt: d.Attributes.CreatedAt,
		}
		if filters.Status != "" && s.Status != filters.Status {
			continue
		}
		if filters.Severity != "" && s.Severity != filters.Severity {
			continue
		}
		if filters.ProgramID != "" && s.ProgramID != filters.ProgramID {
			continue
		}
		summaries = append(summaries, s)
	}
	return summaries, nil
}

func (c *HackerOneClient) GetReputation(ctx context.Context) (*Reputation, error) {
	data, err := c.doRequest(ctx, "GET", "/hackers/me", nil)
	if err != nil {
		return nil, err
	}

	var resp struct {
		Data struct {
			Attributes struct {
				Username   string  `json:"username"`
				Reputation int     `json:"reputation"`
				Signal     float64 `json:"signal"`
				Impact     float64 `json:"impact"`
			} `json:"attributes"`
		} `json:"data"`
	}
	json.Unmarshal(data, &resp)

	return &Reputation{
		Platform:   "hackerone",
		Username:   resp.Data.Attributes.Username,
		Reputation: resp.Data.Attributes.Reputation,
		Signal:     resp.Data.Attributes.Signal,
		Impact:     resp.Data.Attributes.Impact,
	}, nil
}
