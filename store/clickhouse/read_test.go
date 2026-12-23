package clickhouse

import (
	"context"
	"encoding/json"
	"errors"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/ClickHouse/clickhouse-go/v2/lib/driver"

	"github.com/utmstack/go-sdk/v2/store"
)

type recordedQuery struct {
	kind string // "query" or "queryRow"
	sql  string
	args []any
}

type mockRow struct {
	val uint64
	err error
}

func (r *mockRow) Err() error { return r.err }
func (r *mockRow) Scan(dest ...any) error {
	if r.err != nil {
		return r.err
	}
	if len(dest) == 1 {
		if p, ok := dest[0].(*uint64); ok {
			*p = r.val
			return nil
		}
	}
	return errors.New("unexpected scan target")
}
func (r *mockRow) ScanStruct(any) error { return errors.New("unsupported") }

type mockRows struct {
	driver.Rows
	vals []string
	idx  int
}

func (r *mockRows) Next() bool {
	if r.idx >= len(r.vals) {
		return false
	}
	r.idx++
	return true
}
func (r *mockRows) Scan(dest ...any) error {
	if len(dest) == 1 {
		if p, ok := dest[0].(*string); ok {
			*p = r.vals[r.idx-1]
			return nil
		}
	}
	return errors.New("unexpected scan target")
}
func (r *mockRows) ScanStruct(any) error        { return errors.New("unsupported") }
func (r *mockRows) ColumnTypes() []driver.ColumnType { return nil }
func (r *mockRows) Totals(...any) error         { return nil }
func (r *mockRows) Columns() []string           { return nil }
func (r *mockRows) Close() error                { return nil }
func (r *mockRows) Err() error                  { return nil }

type queryMockConn struct {
	driver.Conn

	mu       sync.Mutex
	recorded []recordedQuery
	rowVals  []uint64
	rowsSeq  [][]string
}

func (c *queryMockConn) QueryRow(_ context.Context, query string, args ...any) driver.Row {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.recorded = append(c.recorded, recordedQuery{kind: "queryRow", sql: query, args: append([]any(nil), args...)})
	var v uint64
	if len(c.rowVals) > 0 {
		v = c.rowVals[0]
		c.rowVals = c.rowVals[1:]
	}
	return &mockRow{val: v}
}

func (c *queryMockConn) Query(_ context.Context, query string, args ...any) (driver.Rows, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.recorded = append(c.recorded, recordedQuery{kind: "query", sql: query, args: append([]any(nil), args...)})
	var vals []string
	if len(c.rowsSeq) > 0 {
		vals = c.rowsSeq[0]
		c.rowsSeq = c.rowsSeq[1:]
	}
	return &mockRows{vals: vals}, nil
}

func newTestAlertsDriver(conn driver.Conn) *Driver {
	return &Driver{
		conn: conn,
		cfg: Config{
			Database:       "utmstack",
			Tables:         map[store.Dataset]string{"alerts": "alerts", "logs": "logs"},
			TenantColumn:   "tenantId",
			TimeColumn:     "@timestamp",
			DataTypeColumn: "dataType",
			TextColumns:    map[store.Dataset]string{"logs": "raw"},
			IDColumns:      map[store.Dataset]string{"alerts": "id", "logs": "id"},
			VersionColumns: map[store.Dataset]string{"alerts": "lastUpdate"},
		},
	}
}

func TestVersionedFetchByIDUsesFinalZeroAndLimitBy(t *testing.T) {
	conn := &queryMockConn{
		rowsSeq: [][]string{{`{"id":"a1","status":"Completed"}`}},
	}
	d := newTestAlertsDriver(conn)

	got, err := d.FetchByID(context.Background(), store.Scope{Tenant: "t1", Dataset: "alerts"}, "a1")
	if err != nil {
		t.Fatalf("FetchByID: %v", err)
	}
	if string(got) != `{"id":"a1","status":"Completed"}` {
		t.Fatalf("unexpected row: %s", got)
	}
	if len(conn.recorded) != 1 {
		t.Fatalf("expected 1 query, got %d: %+v", len(conn.recorded), conn.recorded)
	}
	sql := conn.recorded[0].sql
	for _, want := range []string{
		"SELECT formatRow('JSONEachRow', *) FROM (SELECT * FROM `utmstack`.`alerts` WHERE `tenantId` = ? AND `id` = ? ORDER BY `lastUpdate` DESC LIMIT 1 BY `tenantId`, `id`)",
		"SETTINGS final = 0",
	} {
		if !strings.Contains(sql, want) {
			t.Errorf("SQL missing %q\ngot: %s", want, sql)
		}
	}
	wantArgs := []any{"t1", "a1", 1, 0}
	if !reflect.DeepEqual(conn.recorded[0].args, wantArgs) {
		t.Errorf("args = %#v, want %#v", conn.recorded[0].args, wantArgs)
	}
}

func TestVersionedFetchByIDWithExtraFiltersAppliesRestAfterDedup(t *testing.T) {
	conn := &queryMockConn{
		rowsSeq: [][]string{{`{"id":"a1"}`}},
	}
	d := newTestAlertsDriver(conn)

	rows, total, err := d.FetchPage(context.Background(),
		store.Scope{Tenant: "t1", Dataset: "alerts"},
		[]store.Filter{
			{Field: "id", Op: store.OpIn, Value: []string{"a1", "a2"}},
			{Field: "status", Op: store.OpEq, Value: "Open"},
		},
		store.Page{Limit: 10, Fields: []string{"id"}, SkipCount: true},
	)
	if err != nil {
		t.Fatalf("FetchPage: %v", err)
	}
	if total != 0 || len(rows) != 1 {
		t.Fatalf("got rows=%d total=%d", len(rows), total)
	}
	if len(conn.recorded) != 1 {
		t.Fatalf("expected 1 query, got %d", len(conn.recorded))
	}
	sql := conn.recorded[0].sql
	wantSub := "SELECT formatRow('JSONEachRow', `id`) FROM (SELECT `tenantId`, `id`, `lastUpdate`, `@timestamp`, `status` FROM `utmstack`.`alerts` WHERE `tenantId` = ? AND `id` IN (?,?) ORDER BY `lastUpdate` DESC LIMIT 1 BY `tenantId`, `id`) WHERE `status` = ? ORDER BY `@timestamp` DESC LIMIT ? OFFSET ? SETTINGS final = 0"
	if sql != wantSub {
		t.Errorf("SQL mismatch:\n got: %s\nwant: %s", sql, wantSub)
	}
	wantArgs := []any{"t1", "a1", "a2", "Open", 10, 0}
	if !reflect.DeepEqual(conn.recorded[0].args, wantArgs) {
		t.Errorf("args = %#v, want %#v", conn.recorded[0].args, wantArgs)
	}
}

func TestVersionedFetchGeneralRunsTwoStepsWithFinalZeroPhase2(t *testing.T) {
	from := time.Date(2026, 12, 16, 0, 0, 0, 0, time.UTC)
	conn := &queryMockConn{
		rowVals: []uint64{42},
		rowsSeq: [][]string{
			{"a1", "a2"},
			{`{"id":"a1","status":"Open"}`, `{"id":"a2","status":"Open"}`},
		},
	}
	d := newTestAlertsDriver(conn)

	rows, total, err := d.FetchPage(context.Background(),
		store.Scope{Tenant: "t1", Dataset: "alerts", From: from},
		[]store.Filter{{Field: "status", Op: store.OpEq, Value: "Open"}},
		store.Page{Offset: 5, Limit: 2},
	)
	if err != nil {
		t.Fatalf("FetchPage: %v", err)
	}
	if total != 42 || len(rows) != 2 {
		t.Fatalf("got rows=%d total=%d", len(rows), total)
	}
	if len(conn.recorded) != 3 {
		t.Fatalf("expected 3 queries (count + phase1 + phase2), got %d", len(conn.recorded))
	}
	// Phase 1 must select only id (no *) under default FINAL.
	p1 := conn.recorded[1]
	if strings.Contains(p1.sql, "formatRow") || strings.Contains(p1.sql, "final = 0") {
		t.Errorf("phase 1 should select id only under default FINAL: %s", p1.sql)
	}
	if !strings.HasPrefix(p1.sql, "SELECT `id` FROM `utmstack`.`alerts`") {
		t.Errorf("unexpected phase 1 SQL: %s", p1.sql)
	}
	// Phase 2 must fetch only the returned IDs with SETTINGS final = 0 + LIMIT 1 BY.
	p2 := conn.recorded[2]
	wantP2 := "SELECT formatRow('JSONEachRow', *) FROM (SELECT * FROM `utmstack`.`alerts` WHERE `tenantId` = ? AND `@timestamp` >= toDateTime64(?, 3, 'UTC') AND `id` IN (?,?) ORDER BY `lastUpdate` DESC LIMIT 1 BY `tenantId`, `id`) ORDER BY `@timestamp` DESC LIMIT ? SETTINGS final = 0"
	if p2.sql != wantP2 {
		t.Errorf("phase 2 SQL mismatch:\n got: %s\nwant: %s", p2.sql, wantP2)
	}
	wantP2Args := []any{"t1", "2026-12-16 00:00:00.000", "a1", "a2", 2}
	if !reflect.DeepEqual(p2.args, wantP2Args) {
		t.Errorf("phase 2 args = %#v, want %#v", p2.args, wantP2Args)
	}
}

func TestVersionedFetchShortCircuitsWhenEmpty(t *testing.T) {
	t.Run("count zero skips fetch", func(t *testing.T) {
		conn := &queryMockConn{rowVals: []uint64{0}}
		d := newTestAlertsDriver(conn)
		rows, total, err := d.FetchPage(context.Background(),
			store.Scope{Tenant: "t1", Dataset: "alerts"},
			[]store.Filter{{Field: "status", Op: store.OpEq, Value: "Open"}},
			store.Page{Limit: 10},
		)
		if err != nil || total != 0 || len(rows) != 0 {
			t.Fatalf("got rows=%d total=%d err=%v", len(rows), total, err)
		}
		if len(conn.recorded) != 1 {
			t.Fatalf("expected only Count query when total=0, got %d", len(conn.recorded))
		}
	})

	t.Run("phase1 empty skips phase2", func(t *testing.T) {
		conn := &queryMockConn{rowsSeq: [][]string{{}}}
		d := newTestAlertsDriver(conn)
		rows, err := d.FetchN(context.Background(),
			store.Scope{Tenant: "t1", Dataset: "alerts"},
			[]store.Filter{{Field: "status", Op: store.OpEq, Value: "Open"}},
			5,
		)
		if err != nil || len(rows) != 0 {
			t.Fatalf("got rows=%d err=%v", len(rows), err)
		}
		if len(conn.recorded) != 1 {
			t.Fatalf("expected only phase1 query when 0 IDs match, got %d", len(conn.recorded))
		}
	})

	t.Run("empty id IN skips ClickHouse completely", func(t *testing.T) {
		conn := &queryMockConn{}
		d := newTestAlertsDriver(conn)
		rows, total, err := d.FetchPage(context.Background(),
			store.Scope{Tenant: "t1", Dataset: "alerts"},
			[]store.Filter{{Field: "id", Op: store.OpIn, Value: []string{}}},
			store.Page{Limit: 10},
		)
		if err != nil || total != 0 || len(rows) != 0 {
			t.Fatalf("got rows=%d total=%d err=%v", len(rows), total, err)
		}
		if len(conn.recorded) != 0 {
			t.Fatalf("expected 0 queries for empty id IN, got %d", len(conn.recorded))
		}
	})
}

func TestProjectedFieldsSinglePassSkipsWideColumnsAndCount(t *testing.T) {
	conn := &queryMockConn{
		rowsSeq: [][]string{{`{"id":"root-1","status":"Open"}`}},
	}
	d := newTestAlertsDriver(conn)

	rows, total, err := d.FetchPage(context.Background(),
		store.Scope{Tenant: "t1", Dataset: "alerts"},
		[]store.Filter{
			{Field: "name", Op: store.OpEq, Value: "Rule A"},
			{Field: "parentId", Op: store.OpEq, Value: ""},
		},
		store.Page{Limit: 1, Fields: []string{"id", "status"}, SkipCount: true},
	)
	if err != nil {
		t.Fatalf("FetchPage: %v", err)
	}
	if total != 0 || len(rows) != 1 {
		t.Fatalf("got rows=%d total=%d", len(rows), total)
	}
	if len(conn.recorded) != 1 {
		t.Fatalf("expected 1 query, got %d", len(conn.recorded))
	}
	sql := conn.recorded[0].sql
	want := "SELECT formatRow('JSONEachRow', `id`, `status`) FROM `utmstack`.`alerts` WHERE `tenantId` = ? AND `name` = ? AND `parentId` = ? ORDER BY `@timestamp` DESC LIMIT ? OFFSET ?"
	if sql != want {
		t.Errorf("SQL mismatch:\n got: %s\nwant: %s", sql, want)
	}
}

func TestCountByVersionedIDsUsesFinalZero(t *testing.T) {
	conn := &queryMockConn{rowVals: []uint64{1}}
	d := newTestAlertsDriver(conn)

	n, err := d.Count(context.Background(),
		store.Scope{Tenant: "t1", Dataset: "alerts"},
		[]store.Filter{
			{Field: "id", Op: store.OpIn, Value: []string{"a1", "a2"}},
			{Field: "status", Op: store.OpEq, Value: "Open"},
		},
	)
	if err != nil || n != 1 {
		t.Fatalf("Count = %d, err = %v", n, err)
	}
	want := "SELECT count() FROM (SELECT `tenantId`, `id`, `lastUpdate`, `status` FROM `utmstack`.`alerts` WHERE `tenantId` = ? AND `id` IN (?,?) ORDER BY `lastUpdate` DESC LIMIT 1 BY `tenantId`, `id`) WHERE `status` = ? SETTINGS final = 0"
	if conn.recorded[0].sql != want {
		t.Errorf("SQL mismatch:\n got: %s\nwant: %s", conn.recorded[0].sql, want)
	}
}

func TestPlainMergeTreeDatasetKeepsTwoPhaseSubquery(t *testing.T) {
	conn := &queryMockConn{
		rowsSeq: [][]string{{`{"id":"l1"}`}},
	}
	d := newTestAlertsDriver(conn)

	rows, err := d.FetchN(context.Background(),
		store.Scope{Tenant: "t1", Dataset: "logs"},
		[]store.Filter{{Field: "dataSource", Op: store.OpEq, Value: "fw"}},
		10,
	)
	if err != nil || len(rows) != 1 {
		t.Fatalf("FetchN logs: rows=%d err=%v", len(rows), err)
	}
	if len(conn.recorded) != 1 {
		t.Fatalf("expected 1 query for MergeTree logs, got %d", len(conn.recorded))
	}
	sql := conn.recorded[0].sql
	if strings.Contains(sql, "final = 0") || !strings.Contains(sql, "IN (SELECT `id` FROM `utmstack`.`logs`") {
		t.Errorf("unexpected logs SQL: %s", sql)
	}
}

func TestFormatRowExprRejectsInvalidFields(t *testing.T) {
	if _, err := formatRowExpr([]string{""}); err == nil {
		t.Error("expected error for empty field")
	}
	if _, err := formatRowExpr([]string{"adversary.ip"}); err == nil {
		t.Error("expected error for dotted JSON path in projection")
	}
	got, err := formatRowExpr([]string{"id", "status", "id"})
	if err != nil {
		t.Fatalf("formatRowExpr: %v", err)
	}
	if got != "formatRow('JSONEachRow', `id`, `status`)" {
		t.Errorf("got %q", got)
	}
}

var _ = json.RawMessage(nil)
