package opensearch

import (
	"context"
	"encoding/json"
	"fmt"
	"math"
	"net/netip"
	"strconv"
	"strings"
	"time"

	sdkos "github.com/threatwinds/go-sdk/os"
	"github.com/utmstack/go-sdk/v2/store"
)

// buildQuery is the only place the tenant term is added, so no caller can skip it.
func (d *Driver) buildQuery(ctx context.Context, idx []string, s store.Scope, filters []store.Filter) (map[string]any, error) {
	if s.Tenant == "" {
		return nil, store.ErrNoTenant
	}

	must := make([]map[string]any, 0, len(filters)+2)
	mustNot := make([]map[string]any, 0, len(filters))

	if s.Tenant != store.AllTenants {
		must = append(must, map[string]any{"term": map[string]any{d.cfg.TenantField: s.Tenant}})
	}
	if r := d.timeRange(s.From, s.To); r != nil {
		must = append(must, r)
	}

	for _, f := range filters {
		clause, negate, err := d.clauseForIdx(ctx, idx, s.Dataset, f)
		if err != nil {
			return nil, err
		}
		if clause == nil {
			continue
		}
		if negate {
			mustNot = append(mustNot, clause)
		} else {
			must = append(must, clause)
		}
	}

	b := map[string]any{"filter": must}
	if len(mustNot) > 0 {
		b["must_not"] = mustNot
	}
	return map[string]any{"bool": b}, nil
}

func (d *Driver) timeRange(from, to time.Time) map[string]any {
	bounds := map[string]any{}
	if !from.IsZero() {
		bounds["gte"] = from.UTC().Format(time.RFC3339)
	}
	if !to.IsZero() {
		bounds["lte"] = to.UTC().Format(time.RFC3339)
	}
	if len(bounds) == 0 {
		return nil
	}
	return map[string]any{"range": map[string]any{d.cfg.TimestampField: bounds}}
}

// clauseFor handles the one operator that names no field, and leaves the rest
// to filterClause.
func (d *Driver) clauseFor(ds store.Dataset, f store.Filter) (map[string]any, bool, error) {
	return d.clauseForIdx(context.Background(), nil, ds, f)
}

func (d *Driver) clauseForIdx(ctx context.Context, idx []string, ds store.Dataset, f store.Filter) (map[string]any, bool, error) {
	if f.Op != store.OpSearch && f.Op != store.OpNotSearch {
		if f.Op == store.OpEq || f.Op == store.OpNotEq || f.Op == store.OpIn || f.Op == store.OpNotIn {
			// Document IDs live in OpenSearch's built-in _id metadata regardless
			// of whether the _source.id field is mapped as text+keyword (older
			// v11 indices) or keyword (newer v11 indices). Using the native ids
			// query matches across mixed index mappings without needing .keyword.
			if f.Field == "id" {
				if clause, negate, ok, err := idClause(f); ok || err != nil {
					return clause, negate, err
				}
			}
			// parentId also changed from text+keyword to keyword across v11 alert
			// index templates. For non-empty exact matches, matching either form
			// succeeds across both index mappings without shard errors.
			if f.Field == "parentId" && !(f.Op == store.OpEq && isEmptyValue(f.Value)) {
				return dualExactClause("parentId", f)
			}
		}

		// Guard typed OpenSearch fields (numeric, ip) against unparseable string
		// filter values (e.g. severity="info" or status="Merged" on numeric v11
		// alert indices), which would otherwise fail all shards with HTTP 400.
		if info, ok := d.lookupField(ctx, idx, f.Field); ok {
			if isNumericOnly(info) {
				if clause, negate, handled, err := guardTypedFilter(f, func(v any) bool {
					return isValidNumericValue(info.Type, v)
				}); handled || err != nil {
					return clause, negate, err
				}
				// Re-check slice filters after pruning invalid elements.
				if f.Op == store.OpIn || f.Op == store.OpNotIn || f.Op == store.OpContainsAny || f.Op == store.OpNotContainsAny {
					if filtered, ok := filterValidSlice(f.Value, func(v any) bool {
						return isValidNumericValue(info.Type, v)
					}); ok {
						f.Value = filtered
					}
				}
			} else if isIPOnly(info) && (f.Op == store.OpEq || f.Op == store.OpNotEq || f.Op == store.OpIn || f.Op == store.OpNotIn) {
				if clause, negate, handled, err := guardTypedFilter(f, isValidIPValue); handled || err != nil {
					return clause, negate, err
				}
				if f.Op == store.OpIn || f.Op == store.OpNotIn {
					if filtered, ok := filterValidSlice(f.Value, isValidIPValue); ok {
						f.Value = filtered
					}
				}
			}
		}

		if f.Op == store.OpEq || f.Op == store.OpNotEq || f.Op == store.OpIn || f.Op == store.OpNotIn {
			// term/terms match exact tokens: a text-mapped field holds analyzed
			// tokens, so its exact form is the .keyword subfield.
			// Keep bare field name for empty-value OpEq ("must_not exists") so
			// it works on both text and keyword indices.
			if !(f.Op == store.OpEq && isEmptyValue(f.Value)) {
				f.Field = d.exactFieldFor(ctx, idx, f.Field)
			}
		} else if f.Op == store.OpStartsWith || f.Op == store.OpNotStartsWith || f.Op == store.OpEndsWith || f.Op == store.OpNotEndsWith {
			// prefix/wildcard need an unanalyzed string field: use .keyword on
			// text fields and also on ip fields that expose a .keyword subfield
			// (OpenSearch rejects prefix/wildcard directly on ip fields).
			if info, ok := d.lookupField(ctx, idx, f.Field); ok && isIPOnly(info) {
				if _, hasKw := info.Fields["keyword"]; hasKw && !strings.HasSuffix(f.Field, ".keyword") {
					f.Field = f.Field + ".keyword"
				}
			} else {
				f.Field = d.exactFieldFor(ctx, idx, f.Field)
			}
		}
		return filterClause(f)
	}
	field := d.cfg.TextFields[ds]
	if field == "" {
		return nil, false, fmt.Errorf("%w: dataset %q has no text to search", store.ErrUnsupported, ds)
	}
	clause := map[string]any{"match": map[string]any{field: map[string]any{"query": f.Value, "operator": "and"}}}
	return clause, f.Op == store.OpNotSearch, nil
}

func isNumericOnly(info sdkos.FieldInfo) bool {
	if len(info.ConflictTypes) > 0 {
		for typ := range info.ConflictTypes {
			if sdkos.GetFieldTypeCategory(typ) != sdkos.CategoryNumeric {
				return false
			}
		}
		return true
	}
	return sdkos.GetFieldTypeCategory(info.Type) == sdkos.CategoryNumeric
}

func isIPOnly(info sdkos.FieldInfo) bool {
	if len(info.ConflictTypes) > 0 {
		for typ := range info.ConflictTypes {
			if typ != "ip" {
				return false
			}
		}
		return true
	}
	return info.Type == "ip"
}

func isValidNumericValue(fieldType string, v any) bool {
	switch t := v.(type) {
	case int, int8, int16, int32, int64, uint, uint8, uint16, uint32, uint64:
		return true
	case float32:
		return !math.IsNaN(float64(t)) && !math.IsInf(float64(t), 0)
	case float64:
		return !math.IsNaN(t) && !math.IsInf(t, 0)
	case json.Number:
		return isValidNumericString(fieldType, string(t))
	case string:
		return isValidNumericString(fieldType, t)
	case *string:
		return t != nil && isValidNumericString(fieldType, *t)
	default:
		return false
	}
}

func isValidNumericString(fieldType, s string) bool {
	s = strings.TrimSpace(s)
	if s == "" {
		return false
	}
	switch fieldType {
	case "unsigned_long":
		_, err := strconv.ParseUint(s, 10, 64)
		return err == nil
	case "long", "integer", "short", "byte", "token_count":
		_, err := strconv.ParseInt(s, 10, 64)
		return err == nil
	default:
		f, err := strconv.ParseFloat(s, 64)
		return err == nil && !math.IsNaN(f) && !math.IsInf(f, 0)
	}
}

func isValidIPValue(v any) bool {
	var s string
	switch t := v.(type) {
	case string:
		s = t
	case *string:
		if t == nil {
			return false
		}
		s = *t
	default:
		return false
	}
	s = strings.TrimSpace(s)
	if s == "" {
		return false
	}
	if _, err := netip.ParseAddr(s); err == nil {
		return true
	}
	if _, err := netip.ParsePrefix(s); err == nil {
		return true
	}
	return false
}

// guardTypedFilter short-circuits filters whose values cannot parse into the
// target OpenSearch field type. A positive impossible filter becomes match_none;
// a negated impossible filter returns (nil, false, true, nil) so the caller
// omits it (matching all documents, since no valid typed value equals an
// unparseable string).
func guardTypedFilter(f store.Filter, valid func(any) bool) (map[string]any, bool, bool, error) {
	matchNone := map[string]any{"match_none": map[string]any{}}
	switch f.Op {
	case store.OpEq:
		if isEmptyValue(f.Value) {
			return nil, false, false, nil
		}
		if !valid(f.Value) {
			return matchNone, false, true, nil
		}
	case store.OpNotEq:
		if isEmptyValue(f.Value) {
			return nil, false, false, nil
		}
		if !valid(f.Value) {
			return nil, false, true, nil
		}
	case store.OpContains:
		if !valid(f.Value) {
			return matchNone, false, true, nil
		}
	case store.OpNotContains:
		if !valid(f.Value) {
			return nil, false, true, nil
		}
	case store.OpGt, store.OpGte, store.OpLt, store.OpLte:
		if !valid(f.Value) {
			return matchNone, false, true, nil
		}
	case store.OpBetween, store.OpNotBetween:
		vals, err := toSlice(f.Value)
		if err != nil || len(vals) != 2 {
			return nil, false, false, nil
		}
		if !valid(vals[0]) || !valid(vals[1]) {
			if f.Op == store.OpNotBetween {
				return nil, false, true, nil
			}
			return matchNone, false, true, nil
		}
	case store.OpIn, store.OpNotIn, store.OpContainsAny, store.OpNotContainsAny:
		vals, err := toSlice(f.Value)
		if err != nil {
			return nil, false, false, nil
		}
		kept := 0
		for _, v := range vals {
			if valid(v) {
				kept++
			}
		}
		if kept == 0 {
			if f.Op == store.OpNotIn || f.Op == store.OpNotContainsAny {
				return nil, false, true, nil
			}
			return matchNone, false, true, nil
		}
	}
	return nil, false, false, nil
}

func filterValidSlice(v any, valid func(any) bool) ([]any, bool) {
	vals, err := toSlice(v)
	if err != nil {
		return nil, false
	}
	out := make([]any, 0, len(vals))
	for _, elem := range vals {
		if valid(elem) {
			out = append(out, elem)
		}
	}
	return out, true
}

func idClause(f store.Filter) (map[string]any, bool, bool, error) {
	switch f.Op {
	case store.OpEq, store.OpNotEq:
		if isEmptyValue(f.Value) {
			return nil, false, false, nil
		}
		return map[string]any{"ids": map[string]any{"values": []string{fmt.Sprint(f.Value)}}}, f.Op == store.OpNotEq, true, nil
	case store.OpIn, store.OpNotIn:
		vals, err := toSlice(f.Value)
		if err != nil {
			return nil, false, true, err
		}
		ids := make([]string, len(vals))
		for i, v := range vals {
			ids[i] = fmt.Sprint(v)
		}
		return map[string]any{"ids": map[string]any{"values": ids}}, f.Op == store.OpNotIn, true, nil
	default:
		return nil, false, false, nil
	}
}

func dualExactClause(field string, f store.Filter) (map[string]any, bool, error) {
	rawF := f
	rawF.Field = field
	cRaw, negate, err := filterClause(rawF)
	if err != nil {
		return nil, false, err
	}
	kwF := f
	kwF.Field = field + ".keyword"
	cKw, _, err := filterClause(kwF)
	if err != nil {
		return nil, false, err
	}
	return map[string]any{
		"bool": map[string]any{
			"should":               []map[string]any{cRaw, cKw},
			"minimum_should_match": 1,
		},
	}, negate, nil
}

// filterClause reports whether the clause belongs in must_not rather than filter.
func filterClause(f store.Filter) (map[string]any, bool, error) {
	if f.Field == "" {
		return nil, false, fmt.Errorf("opensearch: filter with empty field")
	}
	switch f.Op {
	case store.OpEq:
		if isEmptyValue(f.Value) {
			// "= empty" maps to field-absent, the way a missing value reads.
			return map[string]any{"bool": map[string]any{"must_not": map[string]any{"exists": map[string]any{"field": f.Field}}}}, false, nil
		}
		return map[string]any{"term": map[string]any{f.Field: f.Value}}, false, nil
	case store.OpNotEq:
		return map[string]any{"term": map[string]any{f.Field: f.Value}}, true, nil
	case store.OpIn, store.OpNotIn:
		vals, err := toSlice(f.Value)
		if err != nil {
			return nil, false, err
		}
		return map[string]any{"terms": map[string]any{f.Field: vals}}, f.Op == store.OpNotIn, nil
	case store.OpGt:
		return rangeClause(f.Field, "gt", f.Value), false, nil
	case store.OpGte:
		return rangeClause(f.Field, "gte", f.Value), false, nil
	case store.OpLt:
		return rangeClause(f.Field, "lt", f.Value), false, nil
	case store.OpLte:
		return rangeClause(f.Field, "lte", f.Value), false, nil
	case store.OpBetween:
		vals, err := toSlice(f.Value)
		if err != nil || len(vals) != 2 {
			return nil, false, fmt.Errorf("opensearch: OpBetween on %q needs exactly two bounds", f.Field)
		}
		return map[string]any{"range": map[string]any{
			f.Field: map[string]any{"gte": vals[0], "lte": vals[1]},
		}}, false, nil
	case store.OpContains:
		return map[string]any{"match": map[string]any{f.Field: f.Value}}, false, nil
	case store.OpNotContains:
		return map[string]any{"match": map[string]any{f.Field: f.Value}}, true, nil
	case store.OpExists:
		return map[string]any{"exists": map[string]any{"field": f.Field}}, false, nil
	case store.OpNotExists:
		return map[string]any{"exists": map[string]any{"field": f.Field}}, true, nil
	case store.OpNotBetween:
		vals, err := toSlice(f.Value)
		if err != nil || len(vals) != 2 {
			return nil, false, fmt.Errorf("opensearch: OpNotBetween on %q needs exactly two bounds", f.Field)
		}
		return map[string]any{"range": map[string]any{
			f.Field: map[string]any{"gte": vals[0], "lte": vals[1]},
		}}, true, nil

	// Anchored matching is case-insensitive, like the ClickHouse driver's, so a
	// filter behaves the same whichever store answers it.
	case store.OpStartsWith, store.OpNotStartsWith:
		return map[string]any{"prefix": map[string]any{f.Field: map[string]any{
			"value": fmt.Sprint(f.Value), "case_insensitive": true,
		}}}, f.Op == store.OpNotStartsWith, nil
	case store.OpEndsWith, store.OpNotEndsWith:
		return map[string]any{"wildcard": map[string]any{f.Field: map[string]any{
			"value": "*" + wildcardEscaper.Replace(fmt.Sprint(f.Value)), "case_insensitive": true,
		}}}, f.Op == store.OpNotEndsWith, nil

	case store.OpContainsAny, store.OpNotContainsAny:
		vals, err := toSlice(f.Value)
		if err != nil {
			return nil, false, err
		}
		negate := f.Op == store.OpNotContainsAny
		if len(vals) == 0 {
			// Matches nothing, so its negation matches everything — the same
			// answer the ClickHouse driver gives for an empty list.
			return map[string]any{"match_none": map[string]any{}}, negate, nil
		}
		should := make([]map[string]any, len(vals))
		for i, v := range vals {
			should[i] = map[string]any{"match": map[string]any{f.Field: v}}
		}
		return map[string]any{"bool": map[string]any{"should": should, "minimum_should_match": 1}}, negate, nil
	default:
		return nil, false, fmt.Errorf("%w: operator %q", store.ErrUnsupported, f.Op)
	}
}

// wildcardEscaper keeps a user's text from being read as a pattern.
var wildcardEscaper = strings.NewReplacer(`\`, `\\`, "*", `\*`, "?", `\?`)

func rangeClause(field, op string, v any) map[string]any {
	return map[string]any{"range": map[string]any{field: map[string]any{op: v}}}
}

// isEmptyValue names the values that mean "absent" for an equality filter: nil
// and the zero strings in their typed forms. Anything else — 0, false, [] —
// is a real value and stays a plain term.
func isEmptyValue(v any) bool {
	switch t := v.(type) {
	case nil:
		return true
	case string:
		return t == ""
	case *string:
		return t != nil && *t == ""
	}
	return false
}

func toSlice(v any) ([]any, error) {
	switch t := v.(type) {
	case []any:
		return t, nil
	case []string:
		out := make([]any, len(t))
		for i, s := range t {
			out[i] = s
		}
		return out, nil
	case []int:
		out := make([]any, len(t))
		for i, n := range t {
			out[i] = n
		}
		return out, nil
	case []int64:
		out := make([]any, len(t))
		for i, n := range t {
			out[i] = n
		}
		return out, nil
	default:
		return nil, fmt.Errorf("opensearch: expected a slice, got %T", v)
	}
}

func intervalSpec(iv store.Interval) (string, string, error) {
	if iv.Calendar != store.CalendarNone {
		return "calendar_interval", string(iv.Calendar), nil
	}
	d := iv.Duration
	switch {
	case d <= 0:
		return "", "", fmt.Errorf("opensearch: interval needs a positive Duration or a Calendar unit")
	case d%(24*time.Hour) == 0:
		return "fixed_interval", fmt.Sprintf("%dd", int(d/(24*time.Hour))), nil
	case d%time.Hour == 0:
		return "fixed_interval", fmt.Sprintf("%dh", int(d/time.Hour)), nil
	case d%time.Minute == 0:
		return "fixed_interval", fmt.Sprintf("%dm", int(d/time.Minute)), nil
	default:
		return "fixed_interval", fmt.Sprintf("%ds", int(d/time.Second)), nil
	}
}

// aggBuckets treats a missing aggregation as no buckets: an empty result set
// legitimately produces one.
func aggBuckets(aggs map[string]any, name string) []map[string]any {
	node, ok := aggs[name].(map[string]any)
	if !ok {
		return nil
	}
	raw, ok := node["buckets"].([]any)
	if !ok {
		return nil
	}
	out := make([]map[string]any, 0, len(raw))
	for _, b := range raw {
		if m, ok := b.(map[string]any); ok {
			out = append(out, m)
		}
	}
	return out
}

func bucketKey(b map[string]any) string {
	if s, ok := b["key_as_string"].(string); ok {
		return s
	}
	switch k := b["key"].(type) {
	case string:
		return k
	case float64:
		return fmt.Sprintf("%.0f", k)
	default:
		return fmt.Sprint(k)
	}
}

func bucketCount(b map[string]any) int64 {
	if c, ok := b["doc_count"].(float64); ok {
		return int64(c)
	}
	return 0
}

func bucketTime(b map[string]any) time.Time {
	if ms, ok := b["key"].(float64); ok {
		return time.UnixMilli(int64(ms)).UTC()
	}
	return time.Time{}
}
