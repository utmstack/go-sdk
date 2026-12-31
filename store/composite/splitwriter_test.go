package composite

import (
	"context"
	"encoding/json"
	"errors"
	"testing"
	"time"

	"github.com/utmstack/go-sdk/v2/store"
)

type stubBulkWriter struct {
	writeErr error
	flushErr error
	closeErr error
	docs     [][]byte
	closed   bool
}

func (w *stubBulkWriter) Write(_ store.Scope, doc []byte) error {
	if w.writeErr != nil {
		return w.writeErr
	}
	w.docs = append(w.docs, append([]byte(nil), doc...))
	return nil
}

func (w *stubBulkWriter) Flush(context.Context) error { return w.flushErr }
func (w *stubBulkWriter) Close(context.Context) error {
	w.closed = true
	return w.closeErr
}

type writerFakeStore struct {
	store.Store
	bw           *stubBulkWriter
	ownedIDs     map[string]bool
	fetchErr     error
	fetchCalls   int
	openedWriter int
}

func (s *writerFakeStore) BulkWriter(store.Dataset) (store.BulkWriter, error) {
	s.openedWriter++
	return s.bw, nil
}

func (s *writerFakeStore) FetchPage(_ context.Context, _ store.Scope, filters []store.Filter, _ store.Page) ([]json.RawMessage, int64, error) {
	s.fetchCalls++
	if s.fetchErr != nil {
		return nil, 0, s.fetchErr
	}
	var rows []json.RawMessage
	for _, f := range filters {
		if f.Field != "id" || f.Op != store.OpIn {
			continue
		}
		ids, _ := f.Value.([]string)
		for _, id := range ids {
			if s.ownedIDs[id] {
				b, _ := json.Marshal(map[string]string{"id": id})
				rows = append(rows, b)
			}
		}
	}
	return rows, int64(len(rows)), nil
}

func TestSplitWriterSurfacesSecondaryFlushAndCloseErrorsEvenWhenTolerateSecondary(t *testing.T) {
	cutover := time.Date(2026, 12, 17, 16, 0, 0, 0, time.UTC)
	primBW := &stubBulkWriter{}
	secErr := errors.New("opensearch bulk write failed")
	secBW := &stubBulkWriter{flushErr: secErr, closeErr: secErr}

	var hookCalls []string
	w := &splitWriter{
		cfg: Config{
			Primary:           &writerFakeStore{bw: primBW},
			Secondary:         &writerFakeStore{bw: secBW},
			Cutover:           cutover,
			SecondaryTenant:   "t1",
			TimeField:         "@timestamp",
			TolerateSecondary: true,
			OnSecondaryError: func(op string, _ error) {
				hookCalls = append(hookCalls, op)
			},
		},
		dataset: "alerts",
		primary: primBW,
	}

	oldDoc := []byte(`{"id":"a1","@timestamp":"2026-12-10T00:00:00Z","status":"Completed"}`)
	if err := w.Write(store.Scope{Tenant: "t1", Dataset: "alerts"}, oldDoc); err != nil {
		t.Fatalf("Write: %v", err)
	}

	if err := w.Flush(context.Background()); !errors.Is(err, secErr) {
		t.Fatalf("Flush err = %v, want %v", err, secErr)
	}
	if err := w.Close(context.Background()); !errors.Is(err, secErr) {
		t.Fatalf("Close err = %v, want %v", err, secErr)
	}
	if len(hookCalls) != 2 || hookCalls[0] != "bulk flush" || hookCalls[1] != "bulk close" {
		t.Fatalf("OnSecondaryError calls = %v, want [bulk flush bulk close]", hookCalls)
	}
}

func TestSplitWriterRoutesPrimaryOwnedPreCutoverDocsBackToPrimary(t *testing.T) {
	cutover := time.Date(2026, 12, 29, 12, 52, 20, 0, time.UTC)
	primBW := &stubBulkWriter{}
	secBW := &stubBulkWriter{}
	primStore := &writerFakeStore{bw: primBW, ownedIDs: map[string]bool{"ch-pre": true}}
	secStore := &writerFakeStore{bw: secBW}

	var rewriteCalled int
	w := &splitWriter{
		cfg: Config{
			Primary:         primStore,
			Secondary:       secStore,
			Cutover:         cutover,
			SecondaryTenant: "t1",
			TimeField:       "@timestamp",
			SecondaryWriteDoc: func(doc json.RawMessage) json.RawMessage {
				rewriteCalled++
				return doc
			},
		},
		dataset: "alerts",
		primary: primBW,
	}

	scope := store.Scope{Tenant: "t1", Dataset: "alerts"}
	// 1. Pre-cutover alert that actually lives in Primary (drifted cutover case).
	if err := w.Write(scope, []byte(`{"id":"ch-pre","@timestamp":"2026-12-29T12:50:03Z","status":"Completed"}`)); err != nil {
		t.Fatalf("Write ch-pre: %v", err)
	}
	// 2. Post-cutover alert in Primary.
	if err := w.Write(scope, []byte(`{"id":"ch-post","@timestamp":"2026-12-30T10:00:00Z","status":"Completed"}`)); err != nil {
		t.Fatalf("Write ch-post: %v", err)
	}
	if err := w.Close(context.Background()); err != nil {
		t.Fatalf("Close: %v", err)
	}

	if len(primBW.docs) != 2 {
		t.Fatalf("primary received %d docs, want 2", len(primBW.docs))
	}
	if len(secBW.docs) != 0 || secStore.openedWriter != 0 {
		t.Fatalf("secondary should not be opened when all pre-cutover docs live in primary (docs=%d opened=%d)", len(secBW.docs), secStore.openedWriter)
	}
	if rewriteCalled != 0 {
		t.Fatalf("SecondaryWriteDoc called %d times, want 0", rewriteCalled)
	}
	if primStore.fetchCalls != 1 {
		t.Fatalf("primary ownership check fetchCalls = %d, want 1", primStore.fetchCalls)
	}
}

func TestSplitWriterSplitsMixedPreCutoverBatchByOwnership(t *testing.T) {
	cutover := time.Date(2026, 12, 29, 12, 52, 20, 0, time.UTC)
	primBW := &stubBulkWriter{}
	secBW := &stubBulkWriter{}
	primStore := &writerFakeStore{bw: primBW, ownedIDs: map[string]bool{"ch-pre": true}}
	secStore := &writerFakeStore{bw: secBW}

	w := &splitWriter{
		cfg: Config{
			Primary:         primStore,
			Secondary:       secStore,
			Cutover:         cutover,
			SecondaryTenant: "t1",
			TimeField:       "@timestamp",
		},
		dataset: "alerts",
		primary: primBW,
	}

	scope := store.Scope{Tenant: "t1", Dataset: "alerts"}
	_ = w.Write(scope, []byte(`{"id":"ch-pre","@timestamp":"2026-12-20T00:00:00Z","status":"Completed"}`))
	_ = w.Write(scope, []byte(`{"id":"os-pre","@timestamp":"2026-12-10T00:00:00Z","status":"Completed"}`))
	_ = w.Write(scope, []byte(`{"id":"ch-post","@timestamp":"2026-12-30T00:00:00Z","status":"Completed"}`))

	if err := w.Close(context.Background()); err != nil {
		t.Fatalf("Close: %v", err)
	}
	if len(primBW.docs) != 2 {
		t.Fatalf("primary docs = %d, want 2", len(primBW.docs))
	}
	if len(secBW.docs) != 1 {
		t.Fatalf("secondary docs = %d, want 1", len(secBW.docs))
	}
}

func TestSplitWriterCloseStillClosesPrimaryWhenOwnershipCheckFails(t *testing.T) {
	cutover := time.Date(2026, 12, 29, 12, 52, 20, 0, time.UTC)
	primBW := &stubBulkWriter{}
	fetchErr := errors.New("clickhouse unreachable")
	primStore := &writerFakeStore{bw: primBW, fetchErr: fetchErr}

	w := &splitWriter{
		cfg: Config{
			Primary:         primStore,
			Secondary:       &writerFakeStore{bw: &stubBulkWriter{}},
			Cutover:         cutover,
			SecondaryTenant: "t1",
			TimeField:       "@timestamp",
		},
		dataset: "alerts",
		primary: primBW,
	}

	_ = w.Write(store.Scope{Tenant: "t1", Dataset: "alerts"}, []byte(`{"id":"a1","@timestamp":"2026-12-10T00:00:00Z"}`))
	err := w.Close(context.Background())
	if !errors.Is(err, fetchErr) {
		t.Fatalf("Close err = %v, want %v", err, fetchErr)
	}
	if !primBW.closed {
		t.Fatalf("primary BulkWriter was not closed on ownership lookup failure")
	}
}
