package opensearch

import (
	"context"
	"errors"
	"testing"

	sdkos "github.com/threatwinds/go-sdk/os"
	"github.com/utmstack/go-sdk/v2/store"
)

func newMappedDriver(t *testing.T, kw map[string]bool, byPattern map[string]*sdkos.MergedMapping) *Driver {
	t.Helper()
	d, err := New(Config{
		Layout: SpecLayout{
			"alerts": {Prefix: "v11-alert", DateFormat: "2006-01-02"},
			"logs":   {Prefix: "v11-log", IncludeDataType: true},
		},
		TenantField:   "tenantId",
		KeywordFields: kw,
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	d.mappingFetch = func(_ context.Context, pattern string) (*sdkos.MergedMapping, error) {
		if m, ok := byPattern[pattern]; ok {
			return m, nil
		}
		return nil, errors.New("not found")
	}
	return d
}

func TestExactFieldForResolvesFromLiveMappingAcrossDatasets(t *testing.T) {
	alertMap := &sdkos.MergedMapping{
		Fields: map[string]sdkos.FieldInfo{
			"target.host":  {BaseField: "target.host", Type: "text", Fields: map[string]string{"keyword": "keyword"}},
			"severity":     {BaseField: "severity", Type: "long"},
			"status":       {BaseField: "status", Type: "long"},
			"notes":        {BaseField: "notes", Type: "text"}, // no .keyword subfield
			"adversary.ip": {BaseField: "adversary.ip", Type: "ip", Fields: map[string]string{"keyword": "keyword"}},
			"mixed_field": {
				BaseField:     "mixed_field",
				Type:          "keyword",
				HasConflict:   true,
				Fields:        map[string]string{"keyword": "keyword"},
				ConflictTypes: map[string][]string{"keyword": {"idx1"}, "text": {"idx2"}},
			},
		},
	}
	logMap := &sdkos.MergedMapping{
		Fields: map[string]sdkos.FieldInfo{
			"origin.user": {BaseField: "origin.user", Type: "text", Fields: map[string]string{"keyword": "keyword"}},
			"severity":    {BaseField: "severity", Type: "text", Fields: map[string]string{"keyword": "keyword"}},
		},
	}

	// Intentionally omit target.host and origin.user from static KeywordFields,
	// and include severity to prove live mapping prevents severity.keyword on alerts.
	d := newMappedDriver(t, map[string]bool{"severity": true, "fallback_only": true}, map[string]*sdkos.MergedMapping{
		"v11-alert-*": alertMap,
		"v11-log-*":   logMap,
	})
	ctx := context.Background()

	cases := []struct {
		idx   []string
		field string
		want  string
	}{
		{[]string{"v11-alert-*"}, "target.host", "target.host.keyword"},
		{[]string{"v11-log-*"}, "origin.user", "origin.user.keyword"},
		{[]string{"v11-alert-*"}, "severity", "severity"},
		{[]string{"v11-log-*"}, "severity", "severity.keyword"},
		{[]string{"v11-alert-*"}, "notes", "notes"},
		{[]string{"v11-alert-*"}, "adversary.ip", "adversary.ip"},
		{[]string{"v11-alert-*"}, "mixed_field", "mixed_field.keyword"},
		{[]string{"v11-alert-*"}, "target.host.keyword", "target.host.keyword"},
		{[]string{"v11-alert-*"}, "fallback_only", "fallback_only.keyword"},
		{[]string{"v11-missing-*"}, "fallback_only", "fallback_only.keyword"},
	}

	for _, tc := range cases {
		if got := d.exactFieldFor(ctx, tc.idx, tc.field); got != tc.want {
			t.Errorf("exactFieldFor(%v, %q) = %q, want %q", tc.idx, tc.field, got, tc.want)
		}
	}
}

func TestNumericFieldGuardPreventsShardExceptionsOnAlertsWhilePreservingLogs(t *testing.T) {
	alertMap := &sdkos.MergedMapping{
		Fields: map[string]sdkos.FieldInfo{
			"severity":     {BaseField: "severity", Type: "long"},
			"status":       {BaseField: "status", Type: "long"},
			"adversary.ip": {BaseField: "adversary.ip", Type: "ip", Fields: map[string]string{"keyword": "keyword"}},
		},
	}
	logMap := &sdkos.MergedMapping{
		Fields: map[string]sdkos.FieldInfo{
			"severity": {BaseField: "severity", Type: "text", Fields: map[string]string{"keyword": "keyword"}},
		},
	}

	d := newMappedDriver(t, nil, map[string]*sdkos.MergedMapping{
		"v11-alert-*": alertMap,
		"v11-log-*":   logMap,
	})
	ctx := context.Background()

	// severity="info" on alerts (long) must emit match_none instead of crashing OpenSearch shards.
	q, err := d.buildQuery(ctx, []string{"v11-alert-*"}, store.Scope{Tenant: "t1", Dataset: "alerts"}, []store.Filter{
		{Field: "severity", Op: store.OpEq, Value: "info"},
	})
	if err != nil {
		t.Fatalf("buildQuery alerts severity=info: %v", err)
	}
	want := `{"bool":{"filter":[{"term":{"tenantId":"t1"}},{"match_none":{}}]}}`
	if got := mustJSONString(t, q); got != want {
		t.Fatalf("alerts severity=info got %s, want %s", got, want)
	}

	// severity!="info" on alerts (long) must omit the impossible must_not clause.
	q, err = d.buildQuery(ctx, []string{"v11-alert-*"}, store.Scope{Tenant: "t1", Dataset: "alerts"}, []store.Filter{
		{Field: "severity", Op: store.OpNotEq, Value: "info"},
	})
	if err != nil {
		t.Fatalf("buildQuery alerts severity!=info: %v", err)
	}
	want = `{"bool":{"filter":[{"term":{"tenantId":"t1"}}]}}`
	if got := mustJSONString(t, q); got != want {
		t.Fatalf("alerts severity!=info got %s, want %s", got, want)
	}

	// severity IN ["info", "1"] on alerts must prune "info" and keep "1".
	q, err = d.buildQuery(ctx, []string{"v11-alert-*"}, store.Scope{Tenant: "t1", Dataset: "alerts"}, []store.Filter{
		{Field: "severity", Op: store.OpIn, Value: []string{"info", "1"}},
	})
	if err != nil {
		t.Fatalf("buildQuery alerts severity in: %v", err)
	}
	want = `{"bool":{"filter":[{"term":{"tenantId":"t1"}},{"terms":{"severity":["1"]}}]}}`
	if got := mustJSONString(t, q); got != want {
		t.Fatalf("alerts severity in got %s, want %s", got, want)
	}

	// status IN ["Merged"] (unmapped string on long) must emit match_none; OpNotIn must omit.
	q, err = d.buildQuery(ctx, []string{"v11-alert-*"}, store.Scope{Tenant: "t1", Dataset: "alerts"}, []store.Filter{
		{Field: "status", Op: store.OpIn, Value: []string{"Merged"}},
	})
	if err != nil {
		t.Fatalf("buildQuery alerts status in Merged: %v", err)
	}
	want = `{"bool":{"filter":[{"term":{"tenantId":"t1"}},{"match_none":{}}]}}`
	if got := mustJSONString(t, q); got != want {
		t.Fatalf("alerts status in Merged got %s, want %s", got, want)
	}

	q, err = d.buildQuery(ctx, []string{"v11-alert-*"}, store.Scope{Tenant: "t1", Dataset: "alerts"}, []store.Filter{
		{Field: "status", Op: store.OpNotIn, Value: []string{"Merged"}},
	})
	if err != nil {
		t.Fatalf("buildQuery alerts status not in Merged: %v", err)
	}
	want = `{"bool":{"filter":[{"term":{"tenantId":"t1"}}]}}`
	if got := mustJSONString(t, q); got != want {
		t.Fatalf("alerts status not in Merged got %s, want %s", got, want)
	}

	// severity="info" on logs (text+keyword) must query severity.keyword="info".
	q, err = d.buildQuery(ctx, []string{"v11-log-*"}, store.Scope{Tenant: "t1", Dataset: "logs"}, []store.Filter{
		{Field: "severity", Op: store.OpEq, Value: "info"},
	})
	if err != nil {
		t.Fatalf("buildQuery logs severity=info: %v", err)
	}
	want = `{"bool":{"filter":[{"term":{"tenantId":"t1"}},{"term":{"severity.keyword":"info"}}]}}`
	if got := mustJSONString(t, q); got != want {
		t.Fatalf("logs severity=info got %s, want %s", got, want)
	}

	// IP field guard: non-IP exact filter becomes match_none; prefix uses .keyword subfield.
	q, err = d.buildQuery(ctx, []string{"v11-alert-*"}, store.Scope{Tenant: "t1", Dataset: "alerts"}, []store.Filter{
		{Field: "adversary.ip", Op: store.OpEq, Value: "not-an-ip"},
	})
	if err != nil {
		t.Fatalf("buildQuery alerts invalid ip: %v", err)
	}
	want = `{"bool":{"filter":[{"term":{"tenantId":"t1"}},{"match_none":{}}]}}`
	if got := mustJSONString(t, q); got != want {
		t.Fatalf("alerts invalid ip got %s, want %s", got, want)
	}

	q, err = d.buildQuery(ctx, []string{"v11-alert-*"}, store.Scope{Tenant: "t1", Dataset: "alerts"}, []store.Filter{
		{Field: "adversary.ip", Op: store.OpStartsWith, Value: "192.168."},
	})
	if err != nil {
		t.Fatalf("buildQuery alerts ip prefix: %v", err)
	}
	want = `{"bool":{"filter":[{"term":{"tenantId":"t1"}},{"prefix":{"adversary.ip.keyword":{"case_insensitive":true,"value":"192.168."}}}]}}`
	if got := mustJSONString(t, q); got != want {
		t.Fatalf("alerts ip prefix got %s, want %s", got, want)
	}
}
