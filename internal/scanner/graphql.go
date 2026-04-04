package scanner

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"strings"
)

type GraphQLEndpoint struct {
	URL              string
	HasIntrospection bool
	Schema           *GraphQLSchema
	Findings         []Finding
}

type GraphQLSchema struct {
	Types        []GraphQLType
	QueryType    string
	MutationType string
}

type GraphQLType struct {
	Name   string
	Kind   string
	Fields []GraphQLField
}

type GraphQLField struct {
	Name string
	Type string
	Args []GraphQLArg
}

type GraphQLArg struct {
	Name string
	Type string
}

type introspectionResponse struct {
	Data struct {
		Schema introspectionSchema `json:"__schema"`
	} `json:"data"`
}

type introspectionSchema struct {
	QueryType    *introspectionNamedType `json:"queryType"`
	MutationType *introspectionNamedType `json:"mutationType"`
	Types        []introspectionType     `json:"types"`
}

type introspectionNamedType struct {
	Name string `json:"name"`
}

type introspectionType struct {
	Name   string               `json:"name"`
	Kind   string               `json:"kind"`
	Fields []introspectionField `json:"fields"`
}

type introspectionField struct {
	Name string                 `json:"name"`
	Type introspectionFieldType `json:"type"`
	Args []introspectionArg     `json:"args"`
}

type introspectionFieldType struct {
	Name   *string                 `json:"name"`
	Kind   string                  `json:"kind"`
	OfType *introspectionFieldType `json:"ofType"`
}

type introspectionArg struct {
	Name string                 `json:"name"`
	Type introspectionFieldType `json:"type"`
}

var graphqlPaths = []string{"/graphql", "/api/graphql", "/gql", "/query"}

const introspectionQuery = `{"query":"{ __schema { queryType { name } mutationType { name } types { name kind fields { name type { name kind ofType { name kind } } args { name type { name kind } } } } } }"}`

// findGraphQLEndpoint discovers a GraphQL endpoint for the target and caches the
// result so that subsequent GraphQL checks within the same scan reuse it.
func (s *Scanner) findGraphQLEndpoint(target string, client *http.Client) string {
	s.graphqlOnce.Do(func() {
		u, err := url.Parse(target)
		if err != nil {
			return
		}
		base := fmt.Sprintf("%s://%s", u.Scheme, u.Host)

		for _, path := range graphqlPaths {
			gqlURL := base + path
			body, resp, err := doPost(client, gqlURL, "application/json", `{"query":"{ __typename }"}`)
			if err != nil || resp == nil {
				continue
			}
			if resp.StatusCode == 200 && (strings.Contains(body, "__typename") || strings.Contains(body, "\"data\"") || strings.Contains(body, "\"errors\"")) {
				s.graphqlEndpoint = gqlURL
				return
			}
		}
	})
	return s.graphqlEndpoint
}

func (s *Scanner) checkGraphQLIntrospection(target string, client *http.Client) []Finding {
	gqlURL := s.findGraphQLEndpoint(target, client)
	if gqlURL == "" {
		return nil
	}

	body, resp, err := doPost(client, gqlURL, "application/json", introspectionQuery)
	if err != nil || resp == nil || resp.StatusCode != 200 {
		return nil
	}

	var intrResp introspectionResponse
	if err := json.Unmarshal([]byte(body), &intrResp); err != nil {
		return nil
	}

	if len(intrResp.Data.Schema.Types) == 0 {
		return nil
	}

	var findings []Finding
	findings = append(findings, Finding{
		CheckName:   "graphql-introspection",
		Severity:    SeverityMedium,
		URL:         gqlURL,
		Payload:     truncate(introspectionQuery, 100),
		Evidence:    fmt.Sprintf("Schema exposed: %d types found", len(intrResp.Data.Schema.Types)),
		Description: "GraphQL introspection enabled: full schema enumeration possible, should be disabled in production",
	})

	schema := parseSchema(&intrResp)
	idorFindings := probeGraphQLIDOR(gqlURL, client, schema)
	findings = append(findings, idorFindings...)

	return findings
}

func parseSchema(resp *introspectionResponse) *GraphQLSchema {
	schema := &GraphQLSchema{}
	if resp.Data.Schema.QueryType != nil {
		schema.QueryType = resp.Data.Schema.QueryType.Name
	}
	if resp.Data.Schema.MutationType != nil {
		schema.MutationType = resp.Data.Schema.MutationType.Name
	}

	for _, t := range resp.Data.Schema.Types {
		if strings.HasPrefix(t.Name, "__") {
			continue
		}
		gqlType := GraphQLType{
			Name: t.Name,
			Kind: t.Kind,
		}
		for _, f := range t.Fields {
			field := GraphQLField{
				Name: f.Name,
				Type: resolveTypeName(&f.Type),
			}
			for _, a := range f.Args {
				field.Args = append(field.Args, GraphQLArg{
					Name: a.Name,
					Type: resolveTypeName(&a.Type),
				})
			}
			gqlType.Fields = append(gqlType.Fields, field)
		}
		schema.Types = append(schema.Types, gqlType)
	}
	return schema
}

func resolveTypeName(t *introspectionFieldType) string {
	if t.Name != nil {
		return *t.Name
	}
	if t.OfType != nil {
		return resolveTypeName(t.OfType)
	}
	return t.Kind
}

func probeGraphQLIDOR(gqlURL string, client *http.Client, schema *GraphQLSchema) []Finding {
	if schema == nil {
		return nil
	}

	for _, t := range schema.Types {
		if t.Kind != "OBJECT" {
			continue
		}
		for _, f := range t.Fields {
			for _, arg := range f.Args {
				argTypeLower := strings.ToLower(arg.Type)
				argNameLower := strings.ToLower(arg.Name)
				if argTypeLower != "id" && argTypeLower != "int" && argNameLower != "id" && argNameLower != "userid" {
					continue
				}
				query1 := fmt.Sprintf(`{"query":"{ %s(%s: \"1\") { __typename } }"}`, f.Name, arg.Name)
				query2 := fmt.Sprintf(`{"query":"{ %s(%s: \"2\") { __typename } }"}`, f.Name, arg.Name)

				body1, resp1, err1 := doPost(client, gqlURL, "application/json", query1)
				body2, resp2, err2 := doPost(client, gqlURL, "application/json", query2)

				if err1 != nil || err2 != nil || resp1 == nil || resp2 == nil {
					continue
				}

				if resp1.StatusCode == 200 && resp2.StatusCode == 200 &&
					!strings.Contains(body1, "\"errors\"") && !strings.Contains(body2, "\"errors\"") &&
					body1 != body2 && len(body1) > 20 && len(body2) > 20 {
					return []Finding{{
						CheckName:   "graphql-idor",
						Severity:    SeverityHigh,
						URL:         gqlURL,
						Parameter:   fmt.Sprintf("%s.%s(%s)", t.Name, f.Name, arg.Name),
						Payload:     "ID enumeration: 1 vs 2",
						Evidence:    fmt.Sprintf("Different responses for different IDs (%d vs %d bytes)", len(body1), len(body2)),
						Description: "GraphQL IDOR: object accessible via sequential ID enumeration without authorization",
					}}
				}
			}
		}
	}
	return nil
}

func (s *Scanner) checkGraphQLBatching(target string, client *http.Client) []Finding {
	gqlURL := s.findGraphQLEndpoint(target, client)
	if gqlURL == "" {
		return nil
	}

	batchQuery := `[{"query":"{ __typename }"},{"query":"{ __typename }"},{"query":"{ __typename }"},{"query":"{ __typename }"},{"query":"{ __typename }"}]`
	body, resp, err := doPost(client, gqlURL, "application/json", batchQuery)
	if err != nil || resp == nil {
		return nil
	}

	if resp.StatusCode == 200 {
		trimmed := strings.TrimSpace(body)
		if strings.HasPrefix(trimmed, "[") && strings.Contains(trimmed, "__typename") {
			return []Finding{{
				CheckName:   "graphql-batching",
				Severity:    SeverityMedium,
				URL:         gqlURL,
				Payload:     truncate(batchQuery, 100),
				Evidence:    "Server accepted batched GraphQL queries",
				Description: "GraphQL query batching enabled: allows multiple queries in a single request, potential DoS and brute-force vector",
			}}
		}
	}
	return nil
}

func (s *Scanner) checkGraphQLDepthLimit(target string, client *http.Client) []Finding {
	gqlURL := s.findGraphQLEndpoint(target, client)
	if gqlURL == "" {
		return nil
	}

	deepQuery := `{"query":"{ __schema { types { fields { type { fields { type { fields { type { fields { type { name } } } } } } } } } } }"}`
	body, resp, err := doPost(client, gqlURL, "application/json", deepQuery)
	if err != nil || resp == nil {
		return nil
	}

	lower := strings.ToLower(body)
	if resp.StatusCode == 200 && !strings.Contains(lower, "depth") && !strings.Contains(lower, "complexity") {
		if strings.Contains(body, "\"data\"") || strings.Contains(body, "types") {
			return []Finding{{
				CheckName:   "graphql-depth-limit",
				Severity:    SeverityMedium,
				URL:         gqlURL,
				Payload:     truncate(deepQuery, 100),
				Evidence:    "Server accepted deeply nested query without depth limit",
				Description: "No GraphQL query depth limit: server allows deeply nested queries enabling potential DoS via recursive queries",
			}}
		}
	}
	return nil
}

func (s *Scanner) checkGraphQLFieldSuggestions(target string, client *http.Client) []Finding {
	gqlURL := s.findGraphQLEndpoint(target, client)
	if gqlURL == "" {
		return nil
	}

	query := `{"query":"{ __typenme }"}`
	body, resp, err := doPost(client, gqlURL, "application/json", query)
	if err != nil || resp == nil {
		return nil
	}

	if resp.StatusCode == 200 || resp.StatusCode == 400 {
		lower := strings.ToLower(body)
		if strings.Contains(lower, "did you mean") || strings.Contains(lower, "suggestion") {
			return []Finding{{
				CheckName:   "graphql-field-suggestions",
				Severity:    SeverityLow,
				URL:         gqlURL,
				Payload:     query,
				Evidence:    "Server provides field name suggestions on invalid queries",
				Description: "GraphQL field suggestions enabled: error messages leak schema information through field name suggestions",
			}}
		}
	}
	return nil
}
