package scanner

import (
	"encoding/json"
	"fmt"
	"math"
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
	findings = append(findings, withRaw(resp, body, Finding{
		CheckName:   "graphql-introspection",
		Severity:    SeverityMedium,
		URL:         gqlURL,
		Payload:     truncate(introspectionQuery, 100),
		Evidence:    fmt.Sprintf("Schema exposed: %d types found", len(intrResp.Data.Schema.Types)),
		Description: "GraphQL introspection enabled: full schema enumeration possible, should be disabled in production",
	}))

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
					return []Finding{withRaw(resp1, body1, Finding{
						CheckName:   "graphql-idor",
						Severity:    SeverityHigh,
						URL:         gqlURL,
						Parameter:   fmt.Sprintf("%s.%s(%s)", t.Name, f.Name, arg.Name),
						Payload:     "ID enumeration: 1 vs 2",
						Evidence:    fmt.Sprintf("Different responses for different IDs (%d vs %d bytes)", len(body1), len(body2)),
						Description: "GraphQL IDOR: object accessible via sequential ID enumeration without authorization",
					})}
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
			return []Finding{withRaw(resp, body, Finding{
				CheckName:   "graphql-batching",
				Severity:    SeverityMedium,
				URL:         gqlURL,
				Payload:     truncate(batchQuery, 100),
				Evidence:    "Server accepted batched GraphQL queries",
				Description: "GraphQL query batching enabled: allows multiple queries in a single request, potential DoS and brute-force vector",
			})}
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
			return []Finding{withRaw(resp, body, Finding{
				CheckName:   "graphql-depth-limit",
				Severity:    SeverityMedium,
				URL:         gqlURL,
				Payload:     truncate(deepQuery, 100),
				Evidence:    "Server accepted deeply nested query without depth limit",
				Description: "No GraphQL query depth limit: server allows deeply nested queries enabling potential DoS via recursive queries",
			})}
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
			return []Finding{withRaw(resp, body, Finding{
				CheckName:   "graphql-field-suggestions",
				Severity:    SeverityLow,
				URL:         gqlURL,
				Payload:     query,
				Evidence:    "Server provides field name suggestions on invalid queries",
				Description: "GraphQL field suggestions enabled: error messages leak schema information through field name suggestions",
			})}
		}
	}
	return nil
}

// maxSchemaFuzzTests limits the number of mutation fuzz requests per scan.
const maxSchemaFuzzTests = 50

// graphqlFuzzPayload holds a fuzz value and detection metadata.
type graphqlFuzzPayload struct {
	value   string
	pattern string // response pattern indicating vulnerability (pipe-separated alternatives)
	desc    string
}

// graphqlFuzzPayloads maps argument type categories to injection payloads.
var graphqlFuzzPayloads = map[string][]graphqlFuzzPayload{
	"string": {
		// XSS
		{`<script>alert(1)</script>`, `<script>alert(1)</script>`, "XSS: script tag reflected in response"},
		{`"><img src=x onerror=alert(1)>`, `onerror=alert`, "XSS: event handler reflected in response"},
		// SQLi
		{`' OR '1'='1`, "syntax error", "SQLi: SQL error in response"},
		{`1' AND SLEEP(0)--`, "syntax error", "SQLi: SQL syntax error revealed"},
		{`'; DROP TABLE--`, "syntax error", "SQLi: SQL error on DROP attempt"},
	},
	"int": {
		{`-1`, "", "negative integer accepted"},
		{fmt.Sprintf("%d", math.MaxInt32), "", "MAX_INT32 accepted"},
		{`0`, "", "zero value accepted"},
	},
	"id": {
		{`1`, "", "IDOR: sequential ID 1"},
		{`2`, "", "IDOR: sequential ID 2"},
		{`999999`, "", "IDOR: large sequential ID"},
	},
}

// checkGraphQLSchemaFuzz performs schema-aware fuzzing on GraphQL mutations.
// It introspects the schema, extracts mutation arguments, and injects type-
// appropriate payloads to detect injection vulnerabilities.
func (s *Scanner) checkGraphQLSchemaFuzz(target string, client *http.Client) []Finding {
	gqlURL := s.findGraphQLEndpoint(target, client)
	if gqlURL == "" {
		return nil
	}

	// Fetch introspection schema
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

	schema := parseSchema(&intrResp)
	if schema == nil || schema.MutationType == "" {
		return nil
	}

	// Find the mutation type object in the schema
	var mutationType *GraphQLType
	for i := range schema.Types {
		if schema.Types[i].Name == schema.MutationType {
			mutationType = &schema.Types[i]
			break
		}
	}
	if mutationType == nil || len(mutationType.Fields) == 0 {
		return nil
	}

	var findings []Finding
	testCount := 0

	for _, mutation := range mutationType.Fields {
		if testCount >= maxSchemaFuzzTests {
			break
		}
		for _, arg := range mutation.Args {
			if testCount >= maxSchemaFuzzTests {
				break
			}

			argCategory := classifyArgType(arg.Type)
			payloads, ok := graphqlFuzzPayloads[argCategory]
			if !ok {
				continue
			}

			for _, p := range payloads {
				if testCount >= maxSchemaFuzzTests {
					break
				}
				testCount++

				// Build the fuzzed mutation query
				var query string
				if argCategory == "int" {
					query = fmt.Sprintf(`{"query":"mutation { %s(%s: %s) { __typename } }"}`, mutation.Name, arg.Name, p.value)
				} else {
					escaped := strings.ReplaceAll(p.value, `"`, `\"`)
					escaped = strings.ReplaceAll(escaped, "\n", `\n`)
					query = fmt.Sprintf(`{"query":"mutation { %s(%s: \"%s\") { __typename } }"}`, mutation.Name, arg.Name, escaped)
				}

				fuzzBody, fuzzResp, err := doPost(client, gqlURL, "application/json", query)
				if err != nil || fuzzResp == nil {
					continue
				}

				finding := analyzeSchemaFuzzResponse(gqlURL, mutation.Name, arg.Name, arg.Type, p, fuzzBody, fuzzResp)
				if finding != nil {
					findings = append(findings, *finding)
				}
			}
		}
	}

	return findings
}

// classifyArgType maps a GraphQL type name to a fuzz payload category.
func classifyArgType(typeName string) string {
	lower := strings.ToLower(typeName)
	switch {
	case lower == "int" || lower == "integer" || lower == "float" || lower == "number":
		return "int"
	case lower == "id":
		return "id"
	case lower == "string" || lower == "text" || lower == "email" || lower == "url":
		return "string"
	default:
		return "string"
	}
}

// analyzeSchemaFuzzResponse checks the response from a fuzzed GraphQL mutation
// for error patterns that indicate an injection vulnerability.
func analyzeSchemaFuzzResponse(gqlURL, mutationName, argName, argType string, payload graphqlFuzzPayload, body string, resp *http.Response) *Finding {
	if resp.StatusCode != 200 && resp.StatusCode != 400 {
		return nil
	}

	lower := strings.ToLower(body)

	// Check for SQL error patterns
	sqlErrors := []string{
		"syntax error", "mysql", "postgresql", "sqlite", "oracle",
		"sql server", "odbc", "jdbc", "unclosed quotation", "unterminated",
		"pg_query", "pg_exec", "sqlstate",
	}
	for _, pattern := range sqlErrors {
		if strings.Contains(lower, pattern) {
			// Exclude GraphQL's own "syntax error" messages about query parsing
			if pattern == "syntax error" && strings.Contains(lower, "graphql") {
				continue
			}
			f := withRaw(resp, body, Finding{
				CheckName:   "graphql-schema-fuzz",
				Severity:    SeverityHigh,
				CVSS:        8.6,
				Confidence:  ConfidenceMedium,
				URL:         gqlURL,
				Parameter:   fmt.Sprintf("mutation %s(%s: %s)", mutationName, argName, argType),
				Payload:     payload.value,
				Evidence:    truncate(body, 400),
				Description: fmt.Sprintf("SQL injection via GraphQL mutation %s argument %s: database error pattern detected in response", mutationName, argName),
				Remediation: "Use parameterized queries in GraphQL resolvers. Validate and sanitize all mutation arguments before passing to database queries.",
				PoC:         fmt.Sprintf("curl -s -X POST '%s' -H 'Content-Type: application/json' -d '{\"query\":\"mutation { %s(%s: \\\"%s\\\") { __typename } }\"}'", gqlURL, mutationName, argName, payload.value),
				References:  []string{"https://owasp.org/www-project-web-security-testing-guide/latest/4-Web_Application_Security_Testing/07-Input_Validation_Testing/05-Testing_for_SQL_Injection"},
			})
			return &f
		}
	}

	// Check for XSS reflection (payload appears unescaped in response)
	if payload.pattern != "" && resp.StatusCode == 200 {
		patterns := strings.Split(payload.pattern, "|")
		for _, p := range patterns {
			if strings.Contains(body, p) {
				f := withRaw(resp, body, Finding{
					CheckName:   "graphql-schema-fuzz",
					Severity:    SeverityMedium,
					CVSS:        6.1,
					Confidence:  ConfidenceLow,
					URL:         gqlURL,
					Parameter:   fmt.Sprintf("mutation %s(%s: %s)", mutationName, argName, argType),
					Payload:     payload.value,
					Evidence:    truncate(body, 400),
					Description: fmt.Sprintf("Potential XSS via GraphQL mutation %s argument %s: injected payload reflected in response without encoding", mutationName, argName),
					Remediation: "Encode all output from GraphQL resolvers. Implement input validation on mutation arguments.",
					References:  []string{"https://owasp.org/www-community/attacks/xss/"},
				})
				return &f
			}
		}
	}

	// Check for verbose error messages that leak internal details
	internalLeaks := []string{
		"stack trace", "traceback", "at line", "file \"", "/usr/", "/home/",
		"/var/", "node_modules", "internal server error",
	}
	for _, leak := range internalLeaks {
		if strings.Contains(lower, leak) {
			f := withRaw(resp, body, Finding{
				CheckName:   "graphql-schema-fuzz",
				Severity:    SeverityLow,
				CVSS:        3.7,
				Confidence:  ConfidenceMedium,
				URL:         gqlURL,
				Parameter:   fmt.Sprintf("mutation %s(%s: %s)", mutationName, argName, argType),
				Payload:     payload.value,
				Evidence:    truncate(body, 400),
				Description: fmt.Sprintf("GraphQL mutation %s leaks internal details: error response reveals stack traces or file paths when argument %s receives unexpected input", mutationName, argName),
				Remediation: "Implement custom error handling in GraphQL resolvers. Never expose stack traces or internal paths in production error responses.",
				References:  []string{"https://owasp.org/www-project-web-security-testing-guide/"},
			})
			return &f
		}
	}

	return nil
}
