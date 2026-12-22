package composite

import (
	"context"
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
}

func (w *stubBulkWriter) Write(_ store.Scope, doc []byte) error {
	if w.writeErr != nil {
		return w.writeErr
	}
	w.docs = append(w.docs, append([]byte(nil), doc...))
	return nil
}

func (w *stubBulkWriter) Flush(context.Context) error { return w.flushErr }
func (w *stubBulkWriter) Close(context.Context) error { return w.closeErr }

type writerFakeStore struct {
	store.Store
	bw *stubBulkWriter
}

func (s *writerFakeStore) BulkWriter(store.Dataset) (store.BulkWriter, error) {
	return s.bw, nil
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
