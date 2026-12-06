package project

import (
	"fmt"
	"path/filepath"
	"testing"
	"time"

	"github.com/loudmumble/pry/internal/proxy"
)

func TestLoadHistoryAfterIDKeysetPaginationAndDiscoveryPersistence(t *testing.T) {
	pf, err := CreateProject(filepath.Join(t.TempDir(), "scale.pry"), "scale-test")
	if err != nil {
		t.Fatalf("CreateProject failed: %v", err)
	}
	defer pf.Close()

	var batch []*proxy.RequestEntry
	for i := 1; i <= 15; i++ {
		batch = append(batch, &proxy.RequestEntry{
			ID:             fmt.Sprintf("req-%03d", i),
			Method:         "GET",
			URL:            fmt.Sprintf("https://api.example.com/v1/items/%d", i),
			Host:           "api.example.com",
			Path:           fmt.Sprintf("/v1/items/%d", i),
			Protocol:       "https",
			ResponseStatus: 200,
			Timestamp:      time.Now().UTC().Add(time.Duration(i) * time.Second),
		})
	}
	if err := pf.SaveHistory(batch); err != nil {
		t.Fatalf("SaveHistory failed: %v", err)
	}

	page1, cursor1, err := pf.LoadHistoryAfterID(0, 6)
	if err != nil || len(page1) != 6 || cursor1 <= 0 {
		t.Fatalf("page1 unexpected: len=%d cursor=%d err=%v", len(page1), cursor1, err)
	}
	page2, cursor2, err := pf.LoadHistoryAfterID(cursor1, 6)
	if err != nil || len(page2) != 6 || cursor2 >= cursor1 {
		t.Fatalf("page2 unexpected: len=%d cursor2=%d cursor1=%d err=%v", len(page2), cursor2, cursor1, err)
	}
	if page2[0].ID == page1[len(page1)-1].ID {
		t.Fatalf("keyset cursor returned duplicate row %q", page2[0].ID)
	}

	if err := pf.SaveDiscoveredAssetsJSON("api.example.com", `{"params":["id","role"]}`); err != nil {
		t.Fatalf("SaveDiscoveredAssetsJSON failed: %v", err)
	}
	loaded, err := pf.LoadDiscoveredAssetsJSON()
	if err != nil || loaded["api.example.com"] != `{"params":["id","role"]}` {
		t.Fatalf("LoadDiscoveredAssetsJSON unexpected: %+v err=%v", loaded, err)
	}
}

func BenchmarkProjectHistoryKeysetQuery(b *testing.B) {
	pf, err := CreateProject(filepath.Join(b.TempDir(), "bench.pry"), "bench-test")
	if err != nil {
		b.Fatalf("CreateProject failed: %v", err)
	}
	defer pf.Close()

	var batch []*proxy.RequestEntry
	for i := 0; i < 500; i++ {
		batch = append(batch, &proxy.RequestEntry{
			ID:             fmt.Sprintf("bench-%04d", i),
			Method:         "GET",
			URL:            fmt.Sprintf("https://bench.example.com/item/%d", i),
			Host:           "bench.example.com",
			Path:           fmt.Sprintf("/item/%d", i),
			Protocol:       "https",
			ResponseStatus: 200,
			Timestamp:      time.Now().UTC(),
		})
	}
	if err := pf.SaveHistory(batch); err != nil {
		b.Fatalf("SaveHistory failed: %v", err)
	}

	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		_, _, err := pf.LoadHistoryAfterID(250, 50)
		if err != nil {
			b.Fatalf("LoadHistoryAfterID failed: %v", err)
		}
	}
}
