package opensearch

import (
	"encoding/json"
	"testing"

	"github.com/utmstack/go-sdk/v2/store"
)

func mustJSONString(t *testing.T, v any) string {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatalf("json.Marshal: %v", err)
	}
	return string(b)
}

func TestClauseForIDUsesNativeIDsQueryRegardlessOfKeywordFields(t *testing.T) {
	for _, kw := range []map[string]bool{nil, {"id": true}} {
		d, err := New(Config{
			Layout:        SpecLayout{"alerts": {Prefix: "v11-alert", DateFormat: "2006-01-02"}},
			TenantField:   "tenantId",
			KeywordFields: kw,
		})
		if err != nil {
			t.Fatalf("New: %v", err)
		}

		cases := []struct {
			name   string
			filter store.Filter
			want   string
			negate bool
		}{
			{
				name:   "id eq",
				filter: store.Filter{Field: "id", Op: store.OpEq, Value: "a1"},
				want:   `{"ids":{"values":["a1"]}}`,
				negate: false,
			},
			{
				name:   "id not eq",
				filter: store.Filter{Field: "id", Op: store.OpNotEq, Value: "a1"},
				want:   `{"ids":{"values":["a1"]}}`,
				negate: true,
			},
			{
				name:   "id in",
				filter: store.Filter{Field: "id", Op: store.OpIn, Value: []string{"a1", "a2"}},
				want:   `{"ids":{"values":["a1","a2"]}}`,
				negate: false,
			},
			{
				name:   "id not in",
				filter: store.Filter{Field: "id", Op: store.OpNotIn, Value: []string{"a1"}},
				want:   `{"ids":{"values":["a1"]}}`,
				negate: true,
			},
			{
				name:   "id eq empty checks absent",
				filter: store.Filter{Field: "id", Op: store.OpEq, Value: ""},
				want:   `{"bool":{"must_not":{"exists":{"field":"id"}}}}`,
				negate: false,
			},
		}

		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				got, negate, err := d.clauseFor("alerts", tc.filter)
				if err != nil {
					t.Fatalf("clauseFor: %v", err)
				}
				if negate != tc.negate {
					t.Fatalf("negate = %v, want %v", negate, tc.negate)
				}
				if s := mustJSONString(t, got); s != tc.want {
					t.Fatalf("got %s, want %s", s, tc.want)
				}
			})
		}
	}
}

func TestClauseForParentIDMatchesBothKeywordAndTextSubfield(t *testing.T) {
	d, err := New(Config{
		Layout:        SpecLayout{"alerts": {Prefix: "v11-alert", DateFormat: "2006-01-02"}},
		TenantField:   "tenantId",
		KeywordFields: map[string]bool{"parentId": true},
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}

	got, negate, err := d.clauseFor("alerts", store.Filter{Field: "parentId", Op: store.OpIn, Value: []string{"p1"}})
	if err != nil {
		t.Fatalf("clauseFor parentId in: %v", err)
	}
	want := `{"bool":{"minimum_should_match":1,"should":[{"terms":{"parentId":["p1"]}},{"terms":{"parentId.keyword":["p1"]}}]}}`
	if negate || mustJSONString(t, got) != want {
		t.Fatalf("got (%v) %s, want (false) %s", negate, mustJSONString(t, got), want)
	}

	// Empty parentId check must stay an exists check on bare parentId (never parentId.keyword).
	gotEmpty, negateEmpty, err := d.clauseFor("alerts", store.Filter{Field: "parentId", Op: store.OpEq, Value: ""})
	if err != nil {
		t.Fatalf("clauseFor empty parentId: %v", err)
	}
	wantEmpty := `{"bool":{"must_not":{"exists":{"field":"parentId"}}}}`
	if negateEmpty || mustJSONString(t, gotEmpty) != wantEmpty {
		t.Fatalf("got (%v) %s, want (false) %s", negateEmpty, mustJSONString(t, gotEmpty), wantEmpty)
	}
}
