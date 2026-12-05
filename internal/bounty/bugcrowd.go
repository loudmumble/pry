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

// BugcrowdClient implements the Platform interface for Bugcrowd REST API.
type BugcrowdClient struct {
	apiKey  string
	email   string
	client  *http.Client
	baseURL string
}

func NewBugcrowdClient(apiKey, email string) *BugcrowdClient {
	return &BugcrowdClient{
		apiKey:  apiKey,
		email:   email,
		client:  &http.Client{Timeout: 30 * time.Second},
		baseURL: "https://api.bugcrowd.com",
	}
}

func (c *BugcrowdClient) Name() string { return "bugcrowd" }

func (c *BugcrowdClient) doRequest(ctx context.Context, method, path string, body interface{}) ([]byte, error) {
	var bodyReader io.Reader
	if body != nil {
		data, _ := json.Marshal(body)
		bodyReader = bytes.NewReader(data)
	}
	req, err := http.NewRequestWithContext(ctx, method, c.baseURL+path, bodyReader)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Authorization", "Token "+c.apiKey)
	req.Header.Set("Content-Type", "application/vnd.bugcrowd+json")
	req.Header.Set("Accept", "application/vnd.bugcrowd+json")

	resp, err := c.client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	respBody, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if resp.StatusCode >= 400 {
		return nil, fmt.Errorf("Bugcrowd API %s %s: HTTP %d: %s", method, path, resp.StatusCode, string(respBody))
	}
	return respBody, nil
}

func (c *BugcrowdClient) ListPrograms(ctx context.Context) ([]Program, error) {
	data, err := c.doRequest(ctx, "GET", "/bounties", nil)
	if err != nil {
		return nil, err
	}
	var resp struct {
		Bounties []struct {
			Code      string    `json:"code"`
			Name      string    `json:"name"`
			BriefURL  string    `json:"brief_url"`
			MinReward float64   `json:"min_reward"`
			MaxReward float64   `json:"max_reward"`
			Starts    time.Time `json:"starts_at"`
		} `json:"bounties"`
	}
	json.Unmarshal(data, &resp)

	programs := make([]Program, len(resp.Bounties))
	for i, b := range resp.Bounties {
		programs[i] = Program{
			ID:        b.Code,
			Name:      b.Name,
			URL:       b.BriefURL,
			MinBounty: b.MinReward,
			MaxBounty: b.MaxReward,
			State:     "open",
		}
	}
	return programs, nil
}

func (c *BugcrowdClient) GetProgram(ctx context.Context, id string) (*Program, error) {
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

func (c *BugcrowdClient) GetScope(ctx context.Context, programID string) (*Scope, error) {
	path := fmt.Sprintf("/bounties/%s/target_groups", programID)
	data, err := c.doRequest(ctx, "GET", path, nil)
	if err != nil {
		return nil, err
	}

	var resp struct {
		TargetGroups []struct {
			Targets []struct {
				Name     string `json:"name"`
				URI      string `json:"uri"`
				Category string `json:"category"`
			} `json:"targets"`
		} `json:"target_groups"`
	}
	json.Unmarshal(data, &resp)

	scope := &Scope{ProgramID: programID}
	for _, tg := range resp.TargetGroups {
		for _, t := range tg.Targets {
			scope.Assets = append(scope.Assets, Asset{
				Type:       t.Category,
				Identifier: t.URI,
				Eligible:   true,
			})
		}
	}
	return scope, nil
}

func (c *BugcrowdClient) SubmitReport(ctx context.Context, report *Report) (*SubmissionResult, error) {
	payload := map[string]interface{}{
		"submission": map[string]interface{}{
			"bounty_code": report.ProgramID,
			"title":       report.Title,
			"description": report.Description,
			"severity":    mapSeverityBugcrowd(report.Severity),
			"vrt_id":      report.VulnType,
		},
	}
	data, err := c.doRequest(ctx, "POST", "/submissions", payload)
	if err != nil {
		return nil, err
	}

	var resp struct {
		Submission struct {
			UUID  string `json:"uuid"`
			State string `json:"state"`
		} `json:"submission"`
	}
	json.Unmarshal(data, &resp)

	return &SubmissionResult{
		ReportID: resp.Submission.UUID,
		URL:      fmt.Sprintf("https://bugcrowd.com/submissions/%s", resp.Submission.UUID),
		Status:   resp.Submission.State,
		Platform: "bugcrowd",
	}, nil
}

func (c *BugcrowdClient) GetReport(ctx context.Context, reportID string) (*ReportStatus, error) {
	path := fmt.Sprintf("/submissions/%s", reportID)
	data, err := c.doRequest(ctx, "GET", path, nil)
	if err != nil {
		return nil, err
	}
	var resp struct {
		Submission struct {
			State    string    `json:"state"`
			Severity int       `json:"severity"`
			Reward   float64   `json:"reward_amount"`
			Updated  time.Time `json:"updated_at"`
		} `json:"submission"`
	}
	json.Unmarshal(data, &resp)

	return &ReportStatus{
		ReportID:   reportID,
		Status:     resp.Submission.State,
		BountyPaid: resp.Submission.Reward,
		UpdatedAt:  resp.Submission.Updated,
	}, nil
}

func (c *BugcrowdClient) ListReports(ctx context.Context, filters ReportFilters) ([]ReportSummary, error) {
	data, err := c.doRequest(ctx, "GET", "/submissions", nil)
	if err != nil {
		return nil, err
	}
	var resp struct {
		Submissions []struct {
			UUID       string    `json:"uuid"`
			Title      string    `json:"title"`
			State      string    `json:"state"`
			Severity   int       `json:"severity"`
			Created    time.Time `json:"created_at"`
			BountyCode string    `json:"bounty_code"`
		} `json:"submissions"`
	}
	json.Unmarshal(data, &resp)

	var summaries []ReportSummary
	for _, s := range resp.Submissions {
		sev := fmt.Sprintf("P%d", s.Severity)
		if filters.ProgramID != "" && !strings.EqualFold(s.BountyCode, filters.ProgramID) {
			continue
		}
		if filters.Status != "" && !strings.EqualFold(s.State, filters.Status) {
			continue
		}
		if filters.Severity != "" && !strings.EqualFold(sev, filters.Severity) &&
			fmt.Sprintf("P%d", mapSeverityBugcrowd(strings.ToLower(filters.Severity))) != sev {
			continue
		}
		summaries = append(summaries, ReportSummary{
			ReportID:  s.UUID,
			Title:     s.Title,
			Status:    s.State,
			Severity:  sev,
			Platform:  "bugcrowd",
			ProgramID: s.BountyCode,
			CreatedAt: s.Created,
		})
	}
	return summaries, nil
}

func (c *BugcrowdClient) GetReputation(ctx context.Context) (*Reputation, error) {
	data, err := c.doRequest(ctx, "GET", "/user", nil)
	if err != nil {
		return nil, fmt.Errorf("bugcrowd get reputation: %w", err)
	}
	var resp struct {
		Username   string `json:"username"`
		Email      string `json:"email"`
		Reputation int    `json:"reputation"`
		Rank       int    `json:"rank"`
	}
	_ = json.Unmarshal(data, &resp)
	user := resp.Username
	if user == "" {
		user = resp.Email
	}
	if user == "" {
		user = c.email
	}
	return &Reputation{
		Platform:   "bugcrowd",
		Username:   user,
		Reputation: resp.Reputation,
	}, nil
}

func mapSeverityBugcrowd(severity string) int {
	switch severity {
	case "critical":
		return 1
	case "high":
		return 2
	case "medium":
		return 3
	case "low":
		return 4
	default:
		return 5
	}
}
