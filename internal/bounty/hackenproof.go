package bounty

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"
)

// HackenproofClient implements the Platform interface for Hackenproof API.
type HackenproofClient struct {
	apiKey  string
	client  *http.Client
	baseURL string
}

func NewHackenproofClient(apiKey string) *HackenproofClient {
	return &HackenproofClient{
		apiKey:  apiKey,
		client:  &http.Client{Timeout: 30 * time.Second},
		baseURL: "https://hackenproof.com/api/v1",
	}
}

func (c *HackenproofClient) Name() string { return "hackenproof" }

func (c *HackenproofClient) doRequest(ctx context.Context, method, path string, body interface{}) ([]byte, error) {
	var bodyReader io.Reader
	if body != nil {
		data, _ := json.Marshal(body)
		bodyReader = bytes.NewReader(data)
	}
	req, err := http.NewRequestWithContext(ctx, method, c.baseURL+path, bodyReader)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Authorization", "Bearer "+c.apiKey)
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")

	resp, err := c.client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	respBody, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if resp.StatusCode >= 400 {
		return nil, fmt.Errorf("Hackenproof API %s %s: HTTP %d: %s", method, path, resp.StatusCode, string(respBody))
	}
	return respBody, nil
}

func (c *HackenproofClient) ListPrograms(ctx context.Context) ([]Program, error) {
	data, err := c.doRequest(ctx, "GET", "/programs", nil)
	if err != nil {
		return nil, err
	}
	var resp struct {
		Data []struct {
			ID   string `json:"id"`
			Name string `json:"name"`
			URL  string `json:"url"`
		} `json:"data"`
	}
	json.Unmarshal(data, &resp)

	programs := make([]Program, len(resp.Data))
	for i, d := range resp.Data {
		programs[i] = Program{ID: d.ID, Name: d.Name, URL: d.URL, State: "open"}
	}
	return programs, nil
}

func (c *HackenproofClient) GetProgram(ctx context.Context, id string) (*Program, error) {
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

func (c *HackenproofClient) GetScope(ctx context.Context, programID string) (*Scope, error) {
	path := fmt.Sprintf("/programs/%s/scope", programID)
	data, err := c.doRequest(ctx, "GET", path, nil)
	if err != nil {
		return nil, err
	}
	var resp struct {
		Data []struct {
			Target string `json:"target"`
			Type   string `json:"type"`
		} `json:"data"`
	}
	json.Unmarshal(data, &resp)

	scope := &Scope{ProgramID: programID}
	for _, d := range resp.Data {
		scope.Assets = append(scope.Assets, Asset{
			Type:       d.Type,
			Identifier: d.Target,
			Eligible:   true,
		})
	}
	return scope, nil
}

func (c *HackenproofClient) SubmitReport(ctx context.Context, report *Report) (*SubmissionResult, error) {
	payload := map[string]interface{}{
		"program_id":  report.ProgramID,
		"title":       report.Title,
		"description": report.Description,
		"severity":    report.Severity,
		"vuln_type":   report.VulnType,
	}
	data, err := c.doRequest(ctx, "POST", "/reports", payload)
	if err != nil {
		return nil, err
	}
	var resp struct {
		Data struct {
			ID    string `json:"id"`
			State string `json:"state"`
		} `json:"data"`
	}
	json.Unmarshal(data, &resp)

	return &SubmissionResult{
		ReportID: resp.Data.ID,
		URL:      fmt.Sprintf("https://hackenproof.com/reports/%s", resp.Data.ID),
		Status:   resp.Data.State,
		Platform: "hackenproof",
	}, nil
}

func (c *HackenproofClient) GetReport(ctx context.Context, reportID string) (*ReportStatus, error) {
	path := fmt.Sprintf("/reports/%s", reportID)
	data, err := c.doRequest(ctx, "GET", path, nil)
	if err != nil {
		return nil, err
	}
	var resp struct {
		Data struct {
			State   string    `json:"state"`
			Updated time.Time `json:"updated_at"`
		} `json:"data"`
	}
	json.Unmarshal(data, &resp)
	return &ReportStatus{
		ReportID:  reportID,
		Status:    resp.Data.State,
		UpdatedAt: resp.Data.Updated,
	}, nil
}

func (c *HackenproofClient) ListReports(ctx context.Context, filters ReportFilters) ([]ReportSummary, error) {
	data, err := c.doRequest(ctx, "GET", "/reports", nil)
	if err != nil {
		return nil, err
	}
	var resp struct {
		Data []struct {
			ID        string    `json:"id"`
			Title     string    `json:"title"`
			State     string    `json:"state"`
			Severity  string    `json:"severity"`
			ProgramID string    `json:"program_id"`
			Created   time.Time `json:"created_at"`
		} `json:"data"`
	}
	json.Unmarshal(data, &resp)

	var summaries []ReportSummary
	for _, d := range resp.Data {
		if filters.ProgramID != "" && !strings.EqualFold(d.ProgramID, filters.ProgramID) {
			continue
		}
		if filters.Status != "" && !strings.EqualFold(d.State, filters.Status) {
			continue
		}
		if filters.Severity != "" && !strings.EqualFold(d.Severity, filters.Severity) {
			continue
		}
		summaries = append(summaries, ReportSummary{
			ReportID:  d.ID,
			Title:     d.Title,
			Status:    d.State,
			Severity:  d.Severity,
			ProgramID: d.ProgramID,
			Platform:  "hackenproof",
			CreatedAt: d.Created,
		})
	}
	return summaries, nil
}

func (c *HackenproofClient) GetReputation(ctx context.Context) (*Reputation, error) {
	data, err := c.doRequest(ctx, "GET", "/profile", nil)
	if err != nil {
		return nil, fmt.Errorf("hackenproof get reputation: %w", err)
	}
	var resp struct {
		Data struct {
			Username   string `json:"username"`
			Reputation int    `json:"reputation"`
			Rank       int    `json:"rank"`
		} `json:"data"`
	}
	_ = json.Unmarshal(data, &resp)
	return &Reputation{
		Platform:   "hackenproof",
		Username:   resp.Data.Username,
		Reputation: resp.Data.Reputation,
	}, nil
}
