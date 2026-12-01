package main

import (
	"encoding/json"
	"fmt"
	"net/url"
	"sort"
	"strings"
)

// GeneratedRepeaterItem is a ready-to-run HTTP request generated from an
// OpenAPI/Swagger document or GraphQL introspection schema.
type GeneratedRepeaterItem struct {
	Name       string            `json:"name"`
	Method     string            `json:"method"`
	URL        string            `json:"url"`
	Headers    map[string]string `json:"headers"`
	Body       string            `json:"body"`
	RawRequest string            `json:"raw_request"`
}

// ParseOpenAPIToRepeater converts an OpenAPI 3.x or Swagger 2.x JSON document
// into ready-to-run Repeater items with optional pre-bound Authorization header.
func (a *App) ParseOpenAPIToRepeater(specJSON, baseURLOverride, authHeader string) ([]GeneratedRepeaterItem, error) {
	var doc struct {
		Host     string   `json:"host"`
		BasePath string   `json:"basePath"`
		Schemes  []string `json:"schemes"`
		Servers  []struct {
			URL string `json:"url"`
		} `json:"servers"`
		Paths map[string]map[string]struct {
			Summary     string `json:"summary"`
			OperationID string `json:"operationId"`
			Parameters  []struct {
				Name string `json:"name"`
				In   string `json:"in"`
			} `json:"parameters"`
			RequestBody *struct {
				Content map[string]interface{} `json:"content"`
			} `json:"requestBody"`
		} `json:"paths"`
	}
	if err := json.Unmarshal([]byte(specJSON), &doc); err != nil {
		return nil, fmt.Errorf("parse OpenAPI JSON: %w", err)
	}

	base := strings.TrimRight(strings.TrimSpace(baseURLOverride), "/")
	if base == "" && len(doc.Servers) > 0 {
		base = strings.TrimRight(strings.TrimSpace(doc.Servers[0].URL), "/")
	}
	if base == "" && doc.Host != "" {
		scheme := "https"
		if len(doc.Schemes) > 0 {
			scheme = doc.Schemes[0]
		}
		base = scheme + "://" + doc.Host + strings.TrimRight(doc.BasePath, "/")
	}
	if base == "" {
		base = "https://example.com"
	}

	paths := make([]string, 0, len(doc.Paths))
	for p := range doc.Paths {
		paths = append(paths, p)
	}
	sort.Strings(paths)

	var items []GeneratedRepeaterItem
	for _, path := range paths {
		methods := doc.Paths[path]
		methodKeys := make([]string, 0, len(methods))
		for m := range methods {
			methodKeys = append(methodKeys, m)
		}
		sort.Strings(methodKeys)

		for _, m := range methodKeys {
			upper := strings.ToUpper(m)
			switch upper {
			case "GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS":
			default:
				continue
			}
			op := methods[m]
			resolvedPath := path
			var queryParts []string
			for _, p := range op.Parameters {
				switch p.In {
				case "path":
					resolvedPath = strings.ReplaceAll(resolvedPath, "{"+p.Name+"}", "1")
				case "query":
					queryParts = append(queryParts, url.QueryEscape(p.Name)+"=test")
				}
			}
			fullURL := base + resolvedPath
			if len(queryParts) > 0 {
				fullURL += "?" + strings.Join(queryParts, "&")
			}

			hdrs := map[string]string{
				"Accept": "application/json",
			}
			if strings.TrimSpace(authHeader) != "" {
				hdrs["Authorization"] = strings.TrimSpace(authHeader)
			}
			body := ""
			if op.RequestBody != nil || upper == "POST" || upper == "PUT" || upper == "PATCH" {
				hdrs["Content-Type"] = "application/json"
				body = "{}"
			}

			name := op.Summary
			if name == "" {
				name = op.OperationID
			}
			if name == "" {
				name = upper + " " + path
			}

			items = append(items, GeneratedRepeaterItem{
				Name:       name,
				Method:     upper,
				URL:        fullURL,
				Headers:    hdrs,
				Body:       body,
				RawRequest: formatGeneratedRawRequest(upper, fullURL, hdrs, body),
			})
		}
	}
	return items, nil
}

// ParseGraphQLSchemaToRepeater converts a GraphQL introspection JSON response
// into ready-to-run Repeater POST queries/mutations with optional auth header.
func (a *App) ParseGraphQLSchemaToRepeater(introspectionJSON, endpointURL, authHeader string) ([]GeneratedRepeaterItem, error) {
	var root struct {
		Data struct {
			Schema struct {
				QueryType *struct {
					Name string `json:"name"`
				} `json:"queryType"`
				MutationType *struct {
					Name string `json:"name"`
				} `json:"mutationType"`
				Types []struct {
					Name   string `json:"name"`
					Fields []struct {
						Name string `json:"name"`
						Args []struct {
							Name string `json:"name"`
						} `json:"args"`
					} `json:"fields"`
				} `json:"types"`
			} `json:"__schema"`
		} `json:"data"`
	}
	if err := json.Unmarshal([]byte(introspectionJSON), &root); err != nil {
		return nil, fmt.Errorf("parse GraphQL introspection JSON: %w", err)
	}
	if strings.TrimSpace(endpointURL) == "" {
		endpointURL = "https://example.com/graphql"
	}

	queryType := ""
	if root.Data.Schema.QueryType != nil {
		queryType = root.Data.Schema.QueryType.Name
	}
	mutType := ""
	if root.Data.Schema.MutationType != nil {
		mutType = root.Data.Schema.MutationType.Name
	}

	var items []GeneratedRepeaterItem
	for _, t := range root.Data.Schema.Types {
		opKind := ""
		if t.Name != "" && t.Name == queryType {
			opKind = "query"
		} else if t.Name != "" && t.Name == mutType {
			opKind = "mutation"
		} else {
			continue
		}
		for _, f := range t.Fields {
			gql := fmt.Sprintf("%s { %s }", opKind, f.Name)
			payloadBytes, _ := json.Marshal(map[string]interface{}{
				"query":     gql,
				"variables": map[string]interface{}{},
			})
			hdrs := map[string]string{
				"Content-Type": "application/json",
				"Accept":       "application/json",
			}
			if strings.TrimSpace(authHeader) != "" {
				hdrs["Authorization"] = strings.TrimSpace(authHeader)
			}
			body := string(payloadBytes)
			items = append(items, GeneratedRepeaterItem{
				Name:       opKind + " " + f.Name,
				Method:     "POST",
				URL:        endpointURL,
				Headers:    hdrs,
				Body:       body,
				RawRequest: formatGeneratedRawRequest("POST", endpointURL, hdrs, body),
			})
		}
	}
	return items, nil
}

func formatGeneratedRawRequest(method, rawURL string, headers map[string]string, body string) string {
	u, err := url.Parse(rawURL)
	host := ""
	reqTarget := rawURL
	if err == nil && u.Host != "" {
		host = u.Host
		reqTarget = u.RequestURI()
		if reqTarget == "" {
			reqTarget = "/"
		}
	}
	var b strings.Builder
	fmt.Fprintf(&b, "%s %s HTTP/1.1\r\n", method, reqTarget)
	if host != "" {
		fmt.Fprintf(&b, "Host: %s\r\n", host)
	}
	keys := make([]string, 0, len(headers))
	for k := range headers {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		fmt.Fprintf(&b, "%s: %s\r\n", k, headers[k])
	}
	b.WriteString("\r\n")
	b.WriteString(body)
	return b.String()
}
