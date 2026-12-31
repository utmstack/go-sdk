package composite

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"sync"
	"time"

	"github.com/tidwall/gjson"

	"github.com/threatwinds/go-sdk/catcher"
	"github.com/utmstack/go-sdk/v2/store"
)

const (
	clickhouseTimeReference = "2006-01-02 15:04:05"
	ownershipCheckChunk     = 250
)

type pendingPreCutover struct {
	scope store.Scope
	id    string
	doc   []byte
}

// splitWriter sends each record of a bulk write to whichever store holds it:
// a record from Cutover on goes straight to the primary; a record older than
// Cutover is checked in batch against the primary on Flush/Close so a primary
// record with a drifted cutover or backdated timestamp is still updated in the
// primary instead of being rejected by the secondary.
type splitWriter struct {
	cfg     Config
	dataset store.Dataset
	primary store.BulkWriter

	mu         sync.Mutex
	secondary  store.BulkWriter
	preCutover []pendingPreCutover
}

var _ store.BulkWriter = (*splitWriter)(nil)

func newSplitWriter(c *Store, dataset store.Dataset) (*splitWriter, error) {
	p, err := c.cfg.Primary.BulkWriter(dataset)
	if err != nil {
		return nil, err
	}
	return &splitWriter{cfg: c.cfg, dataset: dataset, primary: p}, nil
}

// secondaryHalf returns the secondary's writer, opening it on first use. A
// batch that never routes a record to the secondary never opens it. An open
// error is returned without being kept: a transient outage must not poison the
// secondary's later writes.
func (w *splitWriter) secondaryHalf() (store.BulkWriter, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.secondary == nil {
		h, err := w.cfg.Secondary.BulkWriter(w.dataset)
		if err != nil {
			return nil, err
		}
		w.secondary = h
	}
	return w.secondary, nil
}

func (w *splitWriter) Write(s store.Scope, doc []byte) error {
	if s.Tenant == "" {
		return store.ErrNoTenant
	}
	// A record older than the cutover belongs to the secondary, the rest to the
	// primary; the routing is by the record's own time, not the scope's.
	t, err := w.docTime(doc)
	if err != nil {
		return err
	}

	if w.secondaryHolds(t) {
		id := gjson.GetBytes(doc, "id").String()
		if id != "" {
			w.mu.Lock()
			w.preCutover = append(w.preCutover, pendingPreCutover{
				scope: s,
				id:    id,
				doc:   append([]byte(nil), doc...),
			})
			w.mu.Unlock()
			return nil
		}
		return w.writeSecondary(s, doc)
	}

	if err := w.primary.Write(s, doc); err != nil {
		return fmt.Errorf("composite: primary bulk write: %w", err)
	}
	return nil
}

func (w *splitWriter) writeSecondary(s store.Scope, doc []byte) error {
	// The secondary has no tenant field: the scope is concrete to it, and
	// its end is clamped to Cutover like a read.
	ss := s
	if ss.Tenant == store.AllTenants {
		ss.Tenant = w.cfg.SecondaryTenant
	}
	if ss.To.IsZero() {
		ss.To = w.cfg.Cutover
	}
	if w.cfg.SecondaryWriteDoc != nil {
		doc = w.cfg.SecondaryWriteDoc(json.RawMessage(doc))
	}
	h, err := w.secondaryHalf()
	if err != nil {
		return err
	}
	if err := h.Write(ss, doc); err != nil {
		return fmt.Errorf("composite: secondary bulk write: %w", err)
	}
	return nil
}

func (w *splitWriter) takePreCutover() []pendingPreCutover {
	w.mu.Lock()
	defer w.mu.Unlock()
	if len(w.preCutover) == 0 {
		return nil
	}
	pending := w.preCutover
	w.preCutover = nil
	return pending
}

// routePreCutover resolves pre-cutover records against Primary in batched ID
// lookups so a record that actually resides in Primary (e.g. due to a drifted
// cutover or backdated timestamp) is written back to Primary instead of being
// misrouted to Secondary.
func (w *splitWriter) routePreCutover(ctx context.Context) error {
	pending := w.takePreCutover()
	if len(pending) == 0 {
		return nil
	}

	idsByTenant := make(map[string][]string)
	seenByTenant := make(map[string]map[string]struct{})
	for _, p := range pending {
		seen, ok := seenByTenant[p.scope.Tenant]
		if !ok {
			seen = make(map[string]struct{})
			seenByTenant[p.scope.Tenant] = seen
		}
		if _, dup := seen[p.id]; dup {
			continue
		}
		seen[p.id] = struct{}{}
		idsByTenant[p.scope.Tenant] = append(idsByTenant[p.scope.Tenant], p.id)
	}

	inPrimary := make(map[string]map[string]bool, len(idsByTenant))
	for tenant, ids := range idsByTenant {
		owned := make(map[string]bool)
		inPrimary[tenant] = owned
		scope := store.Scope{Tenant: tenant, Dataset: w.dataset}
		for start := 0; start < len(ids); start += ownershipCheckChunk {
			end := min(start+ownershipCheckChunk, len(ids))
			chunk := ids[start:end]
			rows, _, err := w.cfg.Primary.FetchPage(ctx, scope, []store.Filter{
				{Field: "id", Op: store.OpIn, Value: chunk},
			}, store.Page{
				Offset:    0,
				Limit:     len(chunk),
				Fields:    []string{"id"},
				SkipCount: true,
			})
			if err != nil {
				return fmt.Errorf("composite: check primary ownership before secondary write: %w", err)
			}
			for _, row := range rows {
				if id := gjson.GetBytes(row, "id").String(); id != "" {
					owned[id] = true
				}
			}
		}
	}

	for _, p := range pending {
		if inPrimary[p.scope.Tenant][p.id] {
			if err := w.primary.Write(p.scope, p.doc); err != nil {
				return fmt.Errorf("composite: primary bulk write: %w", err)
			}
			continue
		}
		if err := w.writeSecondary(p.scope, p.doc); err != nil {
			return err
		}
	}
	return nil
}

// secondaryHolds answers whether a record at time t belongs to the secondary:
// it must be one the secondary serves, before the cutover, and still open.
func (w *splitWriter) secondaryHolds(t time.Time) bool {
	return t.Before(w.cfg.Cutover)
}

func (w *splitWriter) docTime(doc []byte) (time.Time, error) {
	v := gjson.GetBytes(doc, w.cfg.TimeField)
	if !v.Exists() {
		return time.Time{}, catcher.Error("composite: bulk record has no time to route by",
			fmt.Errorf("%q is missing", w.cfg.TimeField), map[string]any{"dataset": w.dataset})
	}
	if t, err := time.Parse(time.RFC3339Nano, v.String()); err == nil {
		return t, nil
	}

	if t, err := time.Parse(clickhouseTimeReference, v.String()); err == nil {
		return t, nil
	}
	return time.Time{}, catcher.Error("composite: bulk record time does not parse",
		fmt.Errorf("%q = %q is not RFC 3339", w.cfg.TimeField, v.String()),
		map[string]any{"dataset": w.dataset})
}

// runHalf closes or flushes both opened halves at once. Primary and secondary
// write failures are both surfaced: TolerateSecondary degrades historical reads
// but must never silently discard failed writes.
func (w *splitWriter) runHalf(op string, ctx context.Context, fn func(bw store.BulkWriter, ctx context.Context) error) error {
	w.mu.Lock()
	sec := w.secondary
	w.mu.Unlock()

	var (
		wg   sync.WaitGroup
		mu   sync.Mutex
		errs = make(map[string]error, 2)
	)
	record := func(name string, err error) {
		if err != nil {
			mu.Lock()
			errs[name] = err
			mu.Unlock()
		}
	}
	wg.Go(func() {
		record("primary", fn(w.primary, ctx))
	})
	if sec != nil {
		wg.Go(func() {
			record("secondary", fn(sec, ctx))
		})
	}
	wg.Wait()

	if pErr, ok := errs["primary"]; ok {
		return pErr
	}
	if lErr, ok := errs["secondary"]; ok {
		if w.cfg.OnSecondaryError != nil {
			w.cfg.OnSecondaryError(op, lErr)
		}
		return fmt.Errorf("composite: secondary %s: %w", op, lErr)
	}
	return nil
}

func (w *splitWriter) Flush(ctx context.Context) error {
	if err := w.routePreCutover(ctx); err != nil {
		return err
	}
	return w.runHalf("bulk flush", ctx, func(bw store.BulkWriter, ctx context.Context) error {
		return bw.Flush(ctx)
	})
}

// Close releases both halves' queues.
func (w *splitWriter) Close(ctx context.Context) error {
	routeErr := w.routePreCutover(ctx)
	closeErr := w.runHalf("bulk close", ctx, func(bw store.BulkWriter, ctx context.Context) error {
		return bw.Close(ctx)
	})
	return errors.Join(routeErr, closeErr)
}
