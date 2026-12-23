package clickhouse

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"time"

	"github.com/utmstack/go-sdk/v2/store"
)

func (d *Driver) Count(ctx context.Context, s store.Scope, filters []store.Filter) (int64, error) {
	tbl, err := d.table(s)
	if err != nil {
		return 0, err
	}

	// On ReplacingMergeTree tables with global final=1, a filter narrowing by
	// ID still triggers PrimaryKeyExpand unless we deduplicate only the
	// matching IDs with SETTINGS final = 0.
	if idCol, verCol := d.cfg.IDColumns[s.Dataset], d.cfg.VersionColumns[s.Dataset]; idCol != "" && verCol != "" {
		idFilters, restFilters, emptyID, err := splitIDFilters(filters, idCol)
		if err != nil {
			return 0, err
		}
		if emptyID {
			return 0, nil
		}
		if len(idFilters) > 0 {
			return d.countByVersionedIDs(ctx, tbl, s, idCol, verCol, idFilters, restFilters)
		}
	}

	pred, args, err := d.where(s, filters)
	if err != nil {
		return 0, err
	}

	var n uint64
	q := fmt.Sprintf("SELECT count() FROM %s WHERE %s", tbl, pred)
	if err := d.conn.QueryRow(ctx, q, args...).Scan(&n); err != nil {
		return 0, fmt.Errorf("clickhouse: count: %w", err)
	}
	return int64(n), nil
}

func (d *Driver) countByVersionedIDs(
	ctx context.Context,
	tbl string,
	s store.Scope,
	idCol, verCol string,
	idFilters, restFilters []store.Filter,
) (int64, error) {
	idQ, err := column(idCol)
	if err != nil {
		return 0, err
	}
	verQ, err := column(verCol)
	if err != nil {
		return 0, err
	}
	tenantQ := quoteIdent(d.cfg.TenantColumn)

	innerPred, innerArgs, err := d.where(s, idFilters)
	if err != nil {
		return 0, err
	}
	innerCols, err := d.dedupSelectColumns(s.Dataset, nil, idCol, verCol, "", restFilters)
	if err != nil {
		return 0, err
	}

	restClause, restArgs, err := d.filterClause(s.Dataset, restFilters)
	if err != nil {
		return 0, err
	}

	q := fmt.Sprintf(
		"SELECT count() FROM (SELECT %s FROM %s WHERE %s ORDER BY %s DESC LIMIT 1 BY %s, %s)%s SETTINGS final = 0",
		innerCols, tbl, innerPred, verQ, tenantQ, idQ, restClause,
	)
	var n uint64
	if err := d.conn.QueryRow(ctx, q, append(innerArgs, restArgs...)...).Scan(&n); err != nil {
		return 0, fmt.Errorf("clickhouse: count: %w", err)
	}
	return int64(n), nil
}

// CountInWindow counts a trailing window ending at Scope.To, or at now when it
// is unset. The bounds are pinned onto the scope so a caller that counts and
// then fetches sees the same window for both.
func (d *Driver) CountInWindow(ctx context.Context, s store.Scope, filters []store.Filter, window time.Duration) (int64, error) {
	if window <= 0 {
		return 0, fmt.Errorf("clickhouse: window must be positive")
	}
	if s.To.IsZero() {
		s.To = time.Now().UTC()
	}
	s.From = s.To.Add(-window)
	return d.Count(ctx, s, filters)
}

func (d *Driver) FetchByID(ctx context.Context, s store.Scope, id string) (json.RawMessage, error) {
	rows, err := d.FetchN(ctx, s, []store.Filter{{Field: "id", Op: store.OpEq, Value: id}}, 1)
	if err != nil {
		return nil, err
	}
	if len(rows) == 0 {
		return nil, store.ErrNotFound
	}
	return rows[0], nil
}

func (d *Driver) FetchN(ctx context.Context, s store.Scope, filters []store.Filter, n int) ([]json.RawMessage, error) {
	return d.fetch(ctx, s, filters, store.Page{Limit: n, SortBy: d.cfg.TimeColumn, Order: store.Desc})
}

func (d *Driver) FetchPage(ctx context.Context, s store.Scope, filters []store.Filter, page store.Page) ([]json.RawMessage, int64, error) {
	var total int64
	if !page.SkipCount {
		var err error
		total, err = d.Count(ctx, s, filters)
		if err != nil {
			return nil, 0, err
		}
		if total == 0 || int64(max(page.Offset, 0)) >= total {
			return []json.RawMessage{}, total, nil
		}
	}
	rows, err := d.fetch(ctx, s, filters, page)
	if err != nil {
		return nil, 0, err
	}
	return rows, total, nil
}

// fetch returns records as JSON. Selecting * by default lets a record keep the
// dynamic half of its shape without this package knowing any of it; callers
// that only need a small set of top-level fields may pass page.Fields to avoid
// reading wide JSON columns.
func (d *Driver) fetch(ctx context.Context, s store.Scope, filters []store.Filter, page store.Page) ([]json.RawMessage, error) {
	tbl, err := d.table(s)
	if err != nil {
		return nil, err
	}

	limit := page.Limit
	if limit <= 0 {
		limit = 100
	}
	offset := max(page.Offset, 0)

	sortBy := page.SortBy
	if sortBy == "" {
		sortBy = d.cfg.TimeColumn
	}
	sortCol, err := column(sortBy)
	if err != nil {
		return nil, err
	}
	order := "DESC"
	if page.Order == store.Asc {
		order = "ASC"
	}

	projExpr, err := formatRowExpr(page.Fields)
	if err != nil {
		return nil, err
	}

	idCol := d.cfg.IDColumns[s.Dataset]
	verCol := d.cfg.VersionColumns[s.Dataset]

	// ReplacingMergeTree datasets configured with both IDColumns and
	// VersionColumns avoid ClickHouse's FINAL + PrimaryKeyExpand on wide
	// fetches: FINAL expands bloom-filter skip index hits back across every
	// overlapping granule by primary key, forcing wide JSON columns to be read
	// for nearly the whole table.
	if idCol != "" && verCol != "" {
		idQ, err := column(idCol)
		if err != nil {
			return nil, err
		}
		verQ, err := column(verCol)
		if err != nil {
			return nil, err
		}
		tenantQ := quoteIdent(d.cfg.TenantColumn)

		idFilters, restFilters, emptyID, err := splitIDFilters(filters, idCol)
		if err != nil {
			return nil, err
		}
		if emptyID {
			return []json.RawMessage{}, nil
		}

		// Fast path: the caller already narrowed by ID (= or IN). Deduplicate
		// only those IDs via SETTINGS final = 0 + LIMIT 1 BY, then apply any
		// remaining predicates (e.g. status/tags) on the deduplicated rows.
		if len(idFilters) > 0 {
			innerPred, innerArgs, err := d.where(s, idFilters)
			if err != nil {
				return nil, err
			}
			innerCols := "*"
			if len(page.Fields) > 0 {
				innerCols, err = d.dedupSelectColumns(s.Dataset, page.Fields, idCol, verCol, sortBy, restFilters)
				if err != nil {
					return nil, err
				}
			}
			restClause, restArgs, err := d.filterClause(s.Dataset, restFilters)
			if err != nil {
				return nil, err
			}
			q := fmt.Sprintf(
				"SELECT %s FROM (SELECT %s FROM %s WHERE %s ORDER BY %s DESC LIMIT 1 BY %s, %s)%s ORDER BY %s %s LIMIT ? OFFSET ? SETTINGS final = 0",
				projExpr, innerCols, tbl, innerPred, verQ, tenantQ, idQ, restClause, sortCol, order,
			)
			args := append(append(innerArgs, restArgs...), limit, offset)
			return d.scanRows(ctx, q, args, limit)
		}

		// General full-record read: Phase 1 selects only the matching IDs under
		// server-default FINAL (reading cheap filter/sort/id columns, never
		// wide JSON payload columns); Phase 2 materialises only those IDs with
		// SETTINGS final = 0 + LIMIT 1 BY so idx_id prunes cleanly without
		// PrimaryKeyExpand.
		if len(page.Fields) == 0 {
			pred, args, err := d.where(s, filters)
			if err != nil {
				return nil, err
			}
			q1 := fmt.Sprintf(
				"SELECT %s FROM %s WHERE %s ORDER BY %s %s LIMIT ? OFFSET ?",
				idQ, tbl, pred, sortCol, order,
			)
			ids, err := d.scanStrings(ctx, q1, append(args, limit, offset), limit)
			if err != nil {
				return nil, err
			}
			if len(ids) == 0 {
				return []json.RawMessage{}, nil
			}
			p2Pred, p2Args, err := d.where(s, []store.Filter{{Field: idCol, Op: store.OpIn, Value: ids}})
			if err != nil {
				return nil, err
			}
			q2 := fmt.Sprintf(
				"SELECT formatRow('JSONEachRow', *) FROM (SELECT * FROM %s WHERE %s ORDER BY %s DESC LIMIT 1 BY %s, %s) ORDER BY %s %s LIMIT ? SETTINGS final = 0",
				tbl, p2Pred, verQ, tenantQ, idQ, sortCol, order,
			)
			return d.scanRows(ctx, q2, append(p2Args, len(ids)), len(ids))
		}
	}

	pred, args, err := d.where(s, filters)
	if err != nil {
		return nil, err
	}

	// Plain MergeTree datasets (no VersionColumns) use the two-phase ID
	// subquery when materialising whole records.
	if idCol != "" && len(page.Fields) == 0 {
		idQ, err := column(idCol)
		if err != nil {
			return nil, err
		}
		q := fmt.Sprintf(
			"SELECT formatRow('JSONEachRow', *) FROM %s WHERE %s AND %s IN "+
				"(SELECT %s FROM %s WHERE %s ORDER BY %s %s LIMIT ? OFFSET ?) "+
				"ORDER BY %s %s LIMIT ?",
			tbl, pred, idQ, idQ, tbl, pred, sortCol, order, sortCol, order,
		)
		outer := append(append([]any{}, args...), args...)
		outer = append(outer, limit, offset, limit)
		return d.scanRows(ctx, q, outer, limit)
	}

	q := fmt.Sprintf(
		"SELECT %s FROM %s WHERE %s ORDER BY %s %s LIMIT ? OFFSET ?",
		projExpr, tbl, pred, sortCol, order,
	)
	args = append(args, limit, offset)

	return d.scanRows(ctx, q, args, limit)
}

func (d *Driver) scanRows(ctx context.Context, q string, args []any, limit int) ([]json.RawMessage, error) {
	rows, err := d.conn.Query(ctx, q, args...)
	if err != nil {
		return nil, fmt.Errorf("clickhouse: fetch: %w", err)
	}
	defer rows.Close()

	out := make([]json.RawMessage, 0, limit)
	for rows.Next() {
		var raw string
		if err := rows.Scan(&raw); err != nil {
			return nil, fmt.Errorf("clickhouse: scan: %w", err)
		}
		out = append(out, json.RawMessage(raw))
	}
	return out, rows.Err()
}

func (d *Driver) scanStrings(ctx context.Context, q string, args []any, limit int) ([]string, error) {
	rows, err := d.conn.Query(ctx, q, args...)
	if err != nil {
		return nil, fmt.Errorf("clickhouse: fetch ids: %w", err)
	}
	defer rows.Close()

	out := make([]string, 0, limit)
	for rows.Next() {
		var s string
		if err := rows.Scan(&s); err != nil {
			return nil, fmt.Errorf("clickhouse: scan id: %w", err)
		}
		out = append(out, s)
	}
	return out, rows.Err()
}

// formatRowExpr builds the SELECT projection. An empty field list selects every
// column; a non-empty list projects only the named top-level columns.
func formatRowExpr(fields []string) (string, error) {
	if len(fields) == 0 {
		return "formatRow('JSONEachRow', *)", nil
	}
	seen := make(map[string]struct{}, len(fields))
	cols := make([]string, 0, len(fields))
	for _, f := range fields {
		if f == "" {
			return "", fmt.Errorf("clickhouse: empty field in projection")
		}
		if isJSONPath(f) {
			return "", fmt.Errorf("clickhouse: projected field %q must be a top-level column", f)
		}
		if _, dup := seen[f]; dup {
			continue
		}
		seen[f] = struct{}{}
		cols = append(cols, quoteIdent(f))
	}
	return "formatRow('JSONEachRow', " + strings.Join(cols, ", ") + ")", nil
}

// splitIDFilters partitions filters into exact ID filters (= / IN on idCol)
// and all remaining filters. emptyID is true when an OpIn on idCol has no
// values, meaning the query matches nothing.
func splitIDFilters(filters []store.Filter, idCol string) (idFilters, rest []store.Filter, emptyID bool, err error) {
	for _, f := range filters {
		if f.Field == idCol && (f.Op == store.OpEq || f.Op == store.OpIn) {
			if f.Op == store.OpIn {
				vals, serr := toSlice(f.Value)
				if serr != nil {
					return nil, nil, false, serr
				}
				if len(vals) == 0 {
					return nil, nil, true, nil
				}
			}
			idFilters = append(idFilters, f)
			continue
		}
		rest = append(rest, f)
	}
	return idFilters, rest, false, nil
}

// filterClause renders non-empty filters into a leading " WHERE ..." clause.
func (d *Driver) filterClause(ds store.Dataset, filters []store.Filter) (string, []any, error) {
	if len(filters) == 0 {
		return "", nil, nil
	}
	clauses := make([]string, 0, len(filters))
	var args []any
	textCol := d.cfg.TextColumns[ds]
	for _, f := range filters {
		c, a, err := renderFilter(f, textCol)
		if err != nil {
			return "", nil, err
		}
		clauses = append(clauses, c)
		args = append(args, a...)
	}
	return " WHERE " + strings.Join(clauses, " AND "), args, nil
}

// dedupSelectColumns returns the minimal top-level column list needed inside a
// LIMIT 1 BY deduplication subquery so outer projection, filtering and sorting
// never read unrelated wide JSON columns.
func (d *Driver) dedupSelectColumns(ds store.Dataset, fields []string, idCol, verCol, sortBy string, restFilters []store.Filter) (string, error) {
	seen := make(map[string]struct{}, len(fields)+len(restFilters)+4)
	cols := make([]string, 0, len(fields)+len(restFilters)+4)
	addRoot := func(field string) error {
		if field == "" {
			return nil
		}
		root := strings.SplitN(field, ".", 2)[0]
		if root == "" {
			return fmt.Errorf("clickhouse: malformed field %q", field)
		}
		if _, dup := seen[root]; dup {
			return nil
		}
		seen[root] = struct{}{}
		cols = append(cols, quoteIdent(root))
		return nil
	}

	for _, name := range []string{d.cfg.TenantColumn, idCol, verCol, sortBy} {
		if err := addRoot(name); err != nil {
			return "", err
		}
	}
	for _, f := range fields {
		if err := addRoot(f); err != nil {
			return "", err
		}
	}
	for _, f := range restFilters {
		if f.Op == store.OpSearch || f.Op == store.OpNotSearch {
			if err := addRoot(d.cfg.TextColumns[ds]); err != nil {
				return "", err
			}
			continue
		}
		if err := addRoot(f.Field); err != nil {
			return "", err
		}
	}
	return strings.Join(cols, ", "), nil
}
