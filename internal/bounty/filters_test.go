package bounty

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestBugcrowdListReportsFiltersAndReputation(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/submissions":
			w.Write([]byte(`{"submissions":[
				{"uuid":"1","title":"XSS","state":"triaged","severity":2,"bounty_code":"prog-a"},
				{"uuid":"2","title":"IDOR","state":"resolved","severity":1,"bounty_code":"prog-b"}
			]}`))
		case "/user":
			w.Write([]byte(`{"username":"researcher1","reputation":1250,"rank":42}`))
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	c := NewBugcrowdClient("token", "me@example.com")
	c.baseURL = srv.URL

	filtered, err := c.ListReports(context.Background(), ReportFilters{ProgramID: "prog-b", Status: "resolved", Severity: "critical"})
	if err != nil {
		t.Fatalf("ListReports failed: %v", err)
	}
	if len(filtered) != 1 || filtered[0].ReportID != "2" {
		t.Fatalf("expected only report 2, got %+v", filtered)
	}

	rep, err := c.GetReputation(context.Background())
	if err != nil {
		t.Fatalf("GetReputation failed: %v", err)
	}
	if rep.Username != "researcher1" || rep.Reputation != 1250 {
		t.Fatalf("unexpected reputation: %+v", rep)
	}
}

func TestHackenproofListReportsFiltersAndReputation(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/reports":
			w.Write([]byte(`{"data":[
				{"id":"10","title":"SQLi","state":"new","severity":"high","program_id":"hp-1"},
				{"id":"11","title":"CSRF","state":"triaged","severity":"medium","program_id":"hp-2"}
			]}`))
		case "/profile":
			w.Write([]byte(`{"data":{"username":"hp_hunter","reputation":800}}`))
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	c := NewHackenproofClient("token")
	c.baseURL = srv.URL

	filtered, err := c.ListReports(context.Background(), ReportFilters{ProgramID: "hp-1", Status: "new", Severity: "high"})
	if err != nil {
		t.Fatalf("ListReports failed: %v", err)
	}
	if len(filtered) != 1 || filtered[0].ReportID != "10" {
		t.Fatalf("expected only report 10, got %+v", filtered)
	}

	rep, err := c.GetReputation(context.Background())
	if err != nil {
		t.Fatalf("GetReputation failed: %v", err)
	}
	if rep.Username != "hp_hunter" || rep.Reputation != 800 {
		t.Fatalf("unexpected reputation: %+v", rep)
	}
}
