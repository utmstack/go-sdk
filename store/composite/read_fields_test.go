package composite

import (
	"context"
	"encoding/json"
	"reflect"
	"testing"
	"time"

	"github.com/utmstack/go-sdk/v2/store"
)

type spyPageStore struct {
	store.Store
	pages      []store.Page
	countCalls int
	rows       []json.RawMessage
	total      int64
}

func (s *spyPageStore) FetchPage(_ context.Context, _ store.Scope, _ []store.Filter, page store.Page) ([]json.RawMessage, int64, error) {
	s.pages = append(s.pages, page)
	if page.SkipCount {
		return s.rows, 0, nil
	}
	return s.rows, s.total, nil
}

func (s *spyPageStore) Count(_ context.Context, _ store.Scope, _ []store.Filter) (int64, error) {
	s.countCalls++
	return s.total, nil
}

func TestCompositeMergedPagePreservesSortFieldAndSkipCount(t *testing.T) {
	cutover := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	prim := &spyPageStore{
		rows:  []json.RawMessage{json.RawMessage(`{"id":"p1","@timestamp":"2026-12-02T00:00:00Z"}`)},
		total: 1,
	}
	sec := &spyPageStore{
		rows:  []json.RawMessage{json.RawMessage(`{"id":"s1","@timestamp":"2026-11-30T00:00:00Z"}`)},
		total: 1,
	}

	c, err := New(Config{
		Primary:           prim,
		Secondary:         sec,
		Cutover:           cutover,
		SecondaryTenant:   "t1",
		SecondaryDatasets: []store.Dataset{"alerts"},
		Now:               func() time.Time { return cutover.Add(48 * time.Hour) },
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}

	rows, total, err := c.FetchPage(context.Background(),
		store.Scope{Tenant: "t1", Dataset: "alerts"},
		nil,
		store.Page{Limit: 2, SortBy: "@timestamp", Order: store.Desc, Fields: []string{"id"}, SkipCount: true},
	)
	if err != nil {
		t.Fatalf("FetchPage: %v", err)
	}
	if total != 0 {
		t.Fatalf("total = %d, want 0 with SkipCount", total)
	}
	if len(rows) != 2 {
		t.Fatalf("got %d rows, want 2", len(rows))
	}
	wantFields := []string{"id", "@timestamp"}
	if !reflect.DeepEqual(prim.pages[0].Fields, wantFields) {
		t.Errorf("primary Fields = %v, want %v", prim.pages[0].Fields, wantFields)
	}
	if !reflect.DeepEqual(sec.pages[0].Fields, wantFields) {
		t.Errorf("secondary Fields = %v, want %v", sec.pages[0].Fields, wantFields)
	}
	if !prim.pages[0].SkipCount || !sec.pages[0].SkipCount {
		t.Error("SkipCount was not propagated to child stores")
	}
}
