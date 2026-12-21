package composite

import (
	"context"
	"slices"
	"testing"
	"time"

	"github.com/utmstack/go-sdk/v2/store"
)

// nameStore answers GroupBy only. Run decides what it does with the field names it is given.
type nameStore struct {
	store.Store
	run func(fields []string)
}

func (n *nameStore) GroupBy(_ context.Context, _ store.Scope, fields []string, _ []store.Filter, _ store.GroupOpts) ([]store.Group, error) {
	n.run(fields)
	return nil, nil
}

// OpenSearch rewrites the names it is given into their .keyword form. The composite hands the same
// names to both stores at once, so a rewrite in place reached the primary — and, when the caller kept
// the slice in a package variable, every later call too.
func TestGroupByNamesAreNotRewrittenForTheOtherStore(t *testing.T) {
	cutover := time.Now().Add(-time.Hour)
	secondaryDone := make(chan struct{})

	var primarySaw []string

	primary := &nameStore{run: func(fields []string) {
		<-secondaryDone
		primarySaw = slices.Clone(fields)
	}}
	secondary := &nameStore{run: func(fields []string) {
		for i := range fields {
			fields[i] += ".keyword"
		}
		close(secondaryDone)
	}}

	c, err := New(Config{
		Primary: primary, Secondary: secondary, Cutover: cutover,
		SecondaryTenant: "t", SecondaryDatasets: []store.Dataset{"alerts"},
	})
	if err != nil {
		t.Fatal(err)
	}

	asked := []string{"tenantId", "name", "dataSource"}
	scope := store.Scope{Tenant: store.AllTenants, Dataset: "alerts", From: cutover.Add(-time.Hour), To: time.Now()}

	if _, err := c.GroupBy(context.Background(), scope, asked, nil, store.GroupOpts{Limit: 10}); err != nil {
		t.Fatal(err)
	}

	want := []string{"tenantId", "name", "dataSource"}
	if !slices.Equal(primarySaw, want) {
		t.Errorf("the primary was asked for %v, want %v", primarySaw, want)
	}

	if !slices.Equal(asked, want) {
		t.Errorf("the caller's names became %v", asked)
	}
}
