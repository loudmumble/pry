package scanner

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func newGraphQLServer(handler func(w http.ResponseWriter, body string)) *httptest.Server {
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/graphql" {
			http.NotFound(w, r)
			return
		}
		if r.Method != "POST" {
			http.NotFound(w, r)
			return
		}
		raw, _ := io.ReadAll(r.Body)
		w.Header().Set("Content-Type", "application/json")
		handler(w, string(raw))
	}))
}

const testIntrospectionResponse = `{
	"data": {
		"__schema": {
			"queryType": {"name": "Query"},
			"mutationType": {"name": "Mutation"},
			"types": [
				{
					"name": "Query",
					"kind": "OBJECT",
					"fields": [
						{
							"name": "user",
							"type": {"name": "User", "kind": "OBJECT", "ofType": null},
							"args": [{"name": "id", "type": {"name": "ID", "kind": "SCALAR"}}]
						},
						{
							"name": "posts",
							"type": {"name": null, "kind": "LIST", "ofType": {"name": "Post", "kind": "OBJECT"}},
							"args": []
						}
					]
				},
				{
					"name": "User",
					"kind": "OBJECT",
					"fields": [
						{"name": "id", "type": {"name": "ID", "kind": "SCALAR", "ofType": null}, "args": []},
						{"name": "name", "type": {"name": "String", "kind": "SCALAR", "ofType": null}, "args": []}
					]
				},
				{
					"name": "Mutation",
					"kind": "OBJECT",
					"fields": [
						{
							"name": "createUser",
							"type": {"name": "User", "kind": "OBJECT", "ofType": null},
							"args": [{"name": "name", "type": {"name": "String", "kind": "SCALAR"}}]
						}
					]
				}
			]
		}
	}
}`

func TestCheckGraphQLIntrospection(t *testing.T) {
	ts := newGraphQLServer(func(w http.ResponseWriter, body string) {
		if strings.Contains(body, "__typename") && !strings.Contains(body, "__schema") {
			w.Write([]byte(`{"data":{"__typename":"Query"}}`))
			return
		}
		if strings.Contains(body, "__schema") {
			w.Write([]byte(testIntrospectionResponse))
			return
		}
		w.Write([]byte(`{"data":null}`))
	})
	defer ts.Close()

	s := New(1, 5*time.Second)
	findings := s.checkGraphQLIntrospection(ts.URL, s.client)
	if len(findings) == 0 {
		t.Fatal("expected introspection finding, got none")
	}

	found := false
	for _, f := range findings {
		if f.CheckName == "graphql-introspection" && f.Severity == SeverityMedium {
			found = true
			if !strings.Contains(f.Evidence, "types found") {
				t.Errorf("evidence should mention types found, got: %s", f.Evidence)
			}
		}
	}
	if !found {
		t.Error("expected medium severity graphql-introspection finding")
	}
}

func TestCheckGraphQLIntrospectionDisabled(t *testing.T) {
	ts := newGraphQLServer(func(w http.ResponseWriter, body string) {
		if strings.Contains(body, "__typename") {
			w.Write([]byte(`{"data":{"__typename":"Query"}}`))
			return
		}
		if strings.Contains(body, "__schema") {
			w.Write([]byte(`{"errors":[{"message":"Introspection is not allowed"}]}`))
			return
		}
		w.Write([]byte(`{"data":null}`))
	})
	defer ts.Close()

	s := New(1, 5*time.Second)
	findings := s.checkGraphQLIntrospection(ts.URL, s.client)
	if len(findings) != 0 {
		t.Errorf("expected no findings when introspection disabled, got %d", len(findings))
	}
}

func TestCheckGraphQLIntrospectionWithIDOR(t *testing.T) {
	ts := newGraphQLServer(func(w http.ResponseWriter, body string) {
		if strings.Contains(body, "__typename") && !strings.Contains(body, "__schema") && !strings.Contains(body, "user") {
			w.Write([]byte(`{"data":{"__typename":"Query"}}`))
			return
		}
		if strings.Contains(body, "__schema") {
			w.Write([]byte(testIntrospectionResponse))
			return
		}
		if strings.Contains(body, "user") {
			if strings.Contains(body, `\"1\"`) || strings.Contains(body, `"1"`) {
				w.Write([]byte(`{"data":{"user":{"__typename":"User","name":"Alice","email":"alice@test.com"}}}`))
			} else {
				w.Write([]byte(`{"data":{"user":{"__typename":"User","name":"Bob","email":"bob@test.com"}}}`))
			}
			return
		}
		w.Write([]byte(`{"data":null}`))
	})
	defer ts.Close()

	s := New(1, 5*time.Second)
	findings := s.checkGraphQLIntrospection(ts.URL, s.client)

	hasIDOR := false
	for _, f := range findings {
		if strings.Contains(f.Description, "IDOR") {
			hasIDOR = true
			if f.Severity != SeverityHigh {
				t.Errorf("IDOR severity = %q, want high", f.Severity)
			}
		}
	}
	if !hasIDOR {
		t.Error("expected IDOR finding from GraphQL introspection check")
	}
}

func TestCheckGraphQLBatching(t *testing.T) {
	ts := newGraphQLServer(func(w http.ResponseWriter, body string) {
		if strings.Contains(body, "__typename") && !strings.HasPrefix(strings.TrimSpace(body), "[") {
			w.Write([]byte(`{"data":{"__typename":"Query"}}`))
			return
		}
		if strings.HasPrefix(strings.TrimSpace(body), "[") {
			w.Write([]byte(`[{"data":{"__typename":"Query"}},{"data":{"__typename":"Query"}},{"data":{"__typename":"Query"}},{"data":{"__typename":"Query"}},{"data":{"__typename":"Query"}}]`))
			return
		}
		w.Write([]byte(`{"data":null}`))
	})
	defer ts.Close()

	s := New(1, 5*time.Second)
	findings := s.checkGraphQLBatching(ts.URL, s.client)
	if len(findings) == 0 {
		t.Fatal("expected batching finding, got none")
	}
	if findings[0].CheckName != "graphql-batching" {
		t.Errorf("check name = %q, want graphql-batching", findings[0].CheckName)
	}
	if findings[0].Severity != SeverityMedium {
		t.Errorf("severity = %q, want medium", findings[0].Severity)
	}
}

func TestCheckGraphQLBatchingDisabled(t *testing.T) {
	ts := newGraphQLServer(func(w http.ResponseWriter, body string) {
		if strings.Contains(body, "__typename") && !strings.HasPrefix(strings.TrimSpace(body), "[") {
			w.Write([]byte(`{"data":{"__typename":"Query"}}`))
			return
		}
		if strings.HasPrefix(strings.TrimSpace(body), "[") {
			w.WriteHeader(http.StatusBadRequest)
			w.Write([]byte(`{"errors":[{"message":"Batching is not supported"}]}`))
			return
		}
		w.Write([]byte(`{"data":null}`))
	})
	defer ts.Close()

	s := New(1, 5*time.Second)
	findings := s.checkGraphQLBatching(ts.URL, s.client)
	if len(findings) != 0 {
		t.Errorf("expected no findings when batching disabled, got %d", len(findings))
	}
}

func TestCheckGraphQLDepthLimit(t *testing.T) {
	ts := newGraphQLServer(func(w http.ResponseWriter, body string) {
		if strings.Contains(body, "__typename") {
			w.Write([]byte(`{"data":{"__typename":"Query"}}`))
			return
		}
		if strings.Contains(body, "__schema") {
			w.Write([]byte(`{"data":{"__schema":{"types":[{"name":"Query","kind":"OBJECT","fields":[]}]}}}`))
			return
		}
		w.Write([]byte(`{"data":null}`))
	})
	defer ts.Close()

	s := New(1, 5*time.Second)
	findings := s.checkGraphQLDepthLimit(ts.URL, s.client)
	if len(findings) == 0 {
		t.Fatal("expected depth limit finding, got none")
	}
	if findings[0].CheckName != "graphql-depth-limit" {
		t.Errorf("check name = %q, want graphql-depth-limit", findings[0].CheckName)
	}
	if findings[0].Severity != SeverityMedium {
		t.Errorf("severity = %q, want medium", findings[0].Severity)
	}
}

func TestCheckGraphQLDepthLimitEnforced(t *testing.T) {
	ts := newGraphQLServer(func(w http.ResponseWriter, body string) {
		if strings.Contains(body, "__typename") {
			w.Write([]byte(`{"data":{"__typename":"Query"}}`))
			return
		}
		if strings.Contains(body, "fields { type { fields") {
			w.Write([]byte(`{"errors":[{"message":"Query depth exceeds maximum allowed depth of 5"}]}`))
			return
		}
		w.Write([]byte(`{"data":null}`))
	})
	defer ts.Close()

	s := New(1, 5*time.Second)
	findings := s.checkGraphQLDepthLimit(ts.URL, s.client)
	if len(findings) != 0 {
		t.Errorf("expected no findings when depth limit enforced, got %d", len(findings))
	}
}

func TestCheckGraphQLFieldSuggestions(t *testing.T) {
	ts := newGraphQLServer(func(w http.ResponseWriter, body string) {
		if strings.Contains(body, "__typename") {
			w.Write([]byte(`{"data":{"__typename":"Query"}}`))
			return
		}
		if strings.Contains(body, "__typenme") {
			w.Write([]byte(`{"errors":[{"message":"Cannot query field \"__typenme\" on type \"Query\". Did you mean \"__typename\"?"}]}`))
			return
		}
		w.Write([]byte(`{"data":null}`))
	})
	defer ts.Close()

	s := New(1, 5*time.Second)
	findings := s.checkGraphQLFieldSuggestions(ts.URL, s.client)
	if len(findings) == 0 {
		t.Fatal("expected field suggestions finding, got none")
	}
	if findings[0].CheckName != "graphql-field-suggestions" {
		t.Errorf("check name = %q, want graphql-field-suggestions", findings[0].CheckName)
	}
	if findings[0].Severity != SeverityLow {
		t.Errorf("severity = %q, want low", findings[0].Severity)
	}
}

func TestCheckGraphQLFieldSuggestionsDisabled(t *testing.T) {
	ts := newGraphQLServer(func(w http.ResponseWriter, body string) {
		if strings.Contains(body, "__typename") {
			w.Write([]byte(`{"data":{"__typename":"Query"}}`))
			return
		}
		if strings.Contains(body, "__typenme") {
			w.Write([]byte(`{"errors":[{"message":"Cannot query field \"__typenme\" on type \"Query\"."}]}`))
			return
		}
		w.Write([]byte(`{"data":null}`))
	})
	defer ts.Close()

	s := New(1, 5*time.Second)
	findings := s.checkGraphQLFieldSuggestions(ts.URL, s.client)
	if len(findings) != 0 {
		t.Errorf("expected no findings when suggestions disabled, got %d", len(findings))
	}
}

func TestFindGraphQLEndpoint(t *testing.T) {
	ts := newGraphQLServer(func(w http.ResponseWriter, body string) {
		w.Write([]byte(`{"data":{"__typename":"Query"}}`))
	})
	defer ts.Close()

	s := New(1, 5*time.Second)
	endpoint := s.findGraphQLEndpoint(ts.URL, s.client)
	if endpoint == "" {
		t.Fatal("findGraphQLEndpoint returned empty string")
	}
	if !strings.HasSuffix(endpoint, "/graphql") {
		t.Errorf("endpoint = %q, want suffix /graphql", endpoint)
	}
}

func TestFindGraphQLEndpointNotFound(t *testing.T) {
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.NotFound(w, r)
	}))
	defer ts.Close()

	s := New(1, 5*time.Second)
	endpoint := s.findGraphQLEndpoint(ts.URL, s.client)
	if endpoint != "" {
		t.Errorf("expected empty endpoint for non-GraphQL server, got %q", endpoint)
	}
}

func TestParseSchema(t *testing.T) {
	resp := &introspectionResponse{}
	if err := parseJSON(testIntrospectionResponse, resp); err != nil {
		t.Fatalf("failed to parse test introspection response: %v", err)
	}

	schema := parseSchema(resp)
	if schema.QueryType != "Query" {
		t.Errorf("QueryType = %q, want Query", schema.QueryType)
	}
	if schema.MutationType != "Mutation" {
		t.Errorf("MutationType = %q, want Mutation", schema.MutationType)
	}

	if len(schema.Types) == 0 {
		t.Fatal("expected types in parsed schema")
	}

	typeNames := make(map[string]bool)
	for _, typ := range schema.Types {
		typeNames[typ.Name] = true
	}
	if !typeNames["Query"] {
		t.Error("missing Query type")
	}
	if !typeNames["User"] {
		t.Error("missing User type")
	}
	if !typeNames["Mutation"] {
		t.Error("missing Mutation type")
	}
}

func TestParseSchemaFieldArgs(t *testing.T) {
	resp := &introspectionResponse{}
	if err := parseJSON(testIntrospectionResponse, resp); err != nil {
		t.Fatalf("failed to parse: %v", err)
	}

	schema := parseSchema(resp)
	for _, typ := range schema.Types {
		if typ.Name != "Query" {
			continue
		}
		for _, field := range typ.Fields {
			if field.Name != "user" {
				continue
			}
			if len(field.Args) != 1 {
				t.Fatalf("user field args = %d, want 1", len(field.Args))
			}
			if field.Args[0].Name != "id" {
				t.Errorf("arg name = %q, want id", field.Args[0].Name)
			}
			if field.Args[0].Type != "ID" {
				t.Errorf("arg type = %q, want ID", field.Args[0].Type)
			}
			return
		}
	}
	t.Error("did not find Query.user field")
}

func TestResolveTypeName(t *testing.T) {
	strName := "String"
	tests := []struct {
		name string
		typ  introspectionFieldType
		want string
	}{
		{
			name: "direct name",
			typ:  introspectionFieldType{Name: &strName, Kind: "SCALAR"},
			want: "String",
		},
		{
			name: "non-null wrapper",
			typ:  introspectionFieldType{Kind: "NON_NULL", OfType: &introspectionFieldType{Name: &strName, Kind: "SCALAR"}},
			want: "String",
		},
		{
			name: "list wrapper",
			typ:  introspectionFieldType{Kind: "LIST", OfType: &introspectionFieldType{Name: &strName, Kind: "SCALAR"}},
			want: "String",
		},
		{
			name: "no name no ofType",
			typ:  introspectionFieldType{Kind: "SCALAR"},
			want: "SCALAR",
		},
	}
	for _, tc := range tests {
		got := resolveTypeName(&tc.typ)
		if got != tc.want {
			t.Errorf("%s: resolveTypeName = %q, want %q", tc.name, got, tc.want)
		}
	}
}

func TestGraphQLChecksNoEndpoint(t *testing.T) {
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.NotFound(w, r)
	}))
	defer ts.Close()

	s := New(1, 5*time.Second)
	checks := []struct {
		name string
		fn   func(string, *http.Client) []Finding
	}{
		{"introspection", s.checkGraphQLIntrospection},
		{"batching", s.checkGraphQLBatching},
		{"depth-limit", s.checkGraphQLDepthLimit},
		{"field-suggestions", s.checkGraphQLFieldSuggestions},
	}
	for _, c := range checks {
		findings := c.fn(ts.URL, s.client)
		if len(findings) != 0 {
			t.Errorf("%s: expected 0 findings for non-GraphQL target, got %d", c.name, len(findings))
		}
	}
}

func TestGraphQLChecksRegisteredInScanner(t *testing.T) {
	s := New(1, 5*time.Second)
	names := make(map[string]bool)
	for _, n := range s.CheckNames() {
		names[n] = true
	}
	gqlChecks := []string{"graphql-introspection", "graphql-batching", "graphql-depth-limit", "graphql-field-suggestions", "graphql-schema-fuzz"}
	for _, c := range gqlChecks {
		if !names[c] {
			t.Errorf("GraphQL check %q not registered in scanner", c)
		}
	}
}

func TestGraphQLChecksInAPIProfile(t *testing.T) {
	p := GetProfile("api")
	checkSet := make(map[string]bool)
	for _, c := range p.Checks {
		checkSet[c] = true
	}
	gqlChecks := []string{"graphql-introspection", "graphql-batching", "graphql-depth-limit", "graphql-field-suggestions"}
	for _, c := range gqlChecks {
		if !checkSet[c] {
			t.Errorf("GraphQL check %q not in API profile", c)
		}
	}
}

func parseJSON(s string, v interface{}) error {
	return json.Unmarshal([]byte(s), v)
}
