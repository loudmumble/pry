package scanner

import (
	"testing"
	"time"
)

func TestFilterCategoriesAndDeadCheckRemoved(t *testing.T) {
	sc := New(2, 2*time.Second)

	for _, c := range sc.Checks {
		if c.Name == "http-smuggling" {
			t.Fatal("dead no-op http-smuggling check should no longer be registered")
		}
	}

	sc.FilterCategories([]string{"xss", "sqli"})
	if len(sc.Checks) == 0 {
		t.Fatal("expected xss/sqli checks to remain after FilterCategories")
	}
	for _, c := range sc.Checks {
		if c.Category != "xss" && c.Category != "sqli" {
			t.Fatalf("unexpected category %q remained after FilterCategories", c.Category)
		}
	}
}
