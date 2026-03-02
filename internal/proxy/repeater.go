package proxy

import (
	"crypto/tls"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"
)

// RepeatRequest represents a request to be sent via the repeater.
type RepeatRequest struct {
	Method  string            `json:"method"`
	URL     string            `json:"url"`
	Headers map[string]string `json:"headers"`
	Body    string            `json:"body"`
	Timeout int               `json:"timeout"` // seconds
}

// RepeatResponse holds the result of a repeated request.
type RepeatResponse struct {
	Status     int               `json:"status"`
	StatusText string            `json:"status_text"`
	Headers    map[string]string `json:"headers"`
	Body       string            `json:"body"`
	Size       int               `json:"size"`
	DurationMs int64             `json:"duration_ms"`
}

// Repeat sends an arbitrary HTTP request and returns the response.
func Repeat(rr RepeatRequest) (*RepeatResponse, error) {
	if rr.URL == "" {
		return nil, fmt.Errorf("URL is required")
	}

	method := strings.ToUpper(rr.Method)
	if method == "" {
		method = "GET"
	}

	timeout := rr.Timeout
	if timeout <= 0 {
		timeout = 30
	}

	var body io.Reader
	if rr.Body != "" {
		body = strings.NewReader(rr.Body)
	}

	req, err := http.NewRequest(method, rr.URL, body)
	if err != nil {
		return nil, fmt.Errorf("failed to create request: %w", err)
	}

	for k, v := range rr.Headers {
		lk := strings.ToLower(k)
		if lk == "host" {
			req.Host = v
			continue
		}
		if lk == "content-length" {
			continue
		}
		req.Header.Set(k, v)
	}

	client := &http.Client{
		Timeout: time.Duration(timeout) * time.Second,
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{InsecureSkipVerify: true},
		},
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}

	start := time.Now()
	resp, err := client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("request failed: %w", err)
	}
	defer resp.Body.Close()

	respBody, err := io.ReadAll(resp.Body)
	if err != nil {
		return nil, fmt.Errorf("failed to read response: %w", err)
	}

	duration := time.Since(start).Milliseconds()

	headers := make(map[string]string)
	for k, v := range resp.Header {
		headers[k] = strings.Join(v, ", ")
	}

	return &RepeatResponse{
		Status:     resp.StatusCode,
		StatusText: resp.Status,
		Headers:    headers,
		Body:       string(respBody),
		Size:       len(respBody),
		DurationMs: duration,
	}, nil
}

// RepeatFromHistory takes a history entry and re-sends it.
func RepeatFromHistory(entry *RequestEntry) (*RepeatResponse, error) {
	if entry == nil {
		return nil, fmt.Errorf("entry is nil")
	}

	headers := make(map[string]string)
	for k, v := range entry.RequestHeaders {
		if len(v) > 0 {
			headers[k] = v[0]
		}
	}

	return Repeat(RepeatRequest{
		Method:  entry.Method,
		URL:     entry.URL,
		Headers: headers,
		Body:    string(entry.RequestBody),
	})
}
