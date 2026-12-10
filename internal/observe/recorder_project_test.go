package observe

import (
	"context"
	"errors"
	"fmt"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"stllm/internal/core"
	"stllm/internal/store"
)

// outageStore is a real database store whose WriteSpend can be made to fail outright (outage) or to commit
// and then report failure (a lost acknowledgement), which makes the recorder spool and replay rows that are
// already written.
type outageStore struct {
	core.Store
	down     atomic.Bool
	lostAcks atomic.Int32
}

func (o *outageStore) WriteSpend(ctx context.Context, logs []core.SpendLog, deltas []core.SpendDelta) error {
	if o.down.Load() {
		return errors.New("database unavailable")
	}
	if err := o.Store.WriteSpend(ctx, logs, deltas); err != nil {
		return err
	}
	if o.lostAcks.Add(-1) >= 0 {
		return errors.New("commit acknowledgement lost")
	}
	return nil
}

// A project's spend travels with the log row through the disk spool: after an outage, a replay and a replay
// of batches that had in fact been committed, the project's budget, its windows and its rollup buckets hold
// every request exactly once.
func TestRecorderProjectSpendSurvivesSpoolReplayExactlyOnce(t *testing.T) {
	ctx := context.Background()
	raw, err := store.Open(ctx, "sqlite://"+filepath.Join(t.TempDir(), "stllm.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer raw.Close()
	ps, bs, rs := raw.(core.ProjectStore), raw.(core.BudgetStore), raw.(core.ReportStore)
	if err := ps.CreateProject(ctx, &core.ProjectRecord{ID: "p1", TeamID: "team-a"}, &core.PoolBudget{},
		[]core.BudgetWindow{{Duration: "1d", MaxBudget: 1000}}); err != nil {
		t.Fatal(err)
	}
	st := &outageStore{Store: raw}
	st.down.Store(true)
	dir := filepath.Join(t.TempDir(), "spool")
	r := NewRecorder(st, RecorderOptions{BatchSize: 20, FlushInterval: 5 * time.Millisecond, SpoolDir: dir,
		ReplayInterval: 10 * time.Millisecond, Logger: quietLogger(), Metrics: NewMetrics()})
	const n = 200
	mk := func(i int) *core.SpendLog {
		l := mkLog(fmt.Sprintf("p%04d", i), 0.25)
		l.ProjectID = "p1"
		l.Charges = []core.Charge{{Kind: core.ScopeProject, ID: "p1"}}
		return l
	}
	for i := 0; i < n; i++ {
		r.Record(mk(i))
	}
	waitFor(t, "everything spooled", func() bool { return r.Stats().Spooled == n })
	if p, _ := bs.GetPool(ctx, core.ScopeProject, "p1"); p.Spend != 0 {
		t.Fatalf("project charged during the outage: %v", p.Spend)
	}
	// The database comes back, but the first replayed batches commit without the recorder learning of it.
	st.lostAcks.Store(3)
	st.down.Store(false)
	waitFor(t, "replay", func() bool {
		_, total, qerr := raw.QueryLogs(ctx, core.LogFilter{ProjectID: "p1", Page: core.Page{Limit: 1}})
		return qerr == nil && total == n && len(spoolFiles(t, dir)) == 0
	})
	// A straggler delivered twice directly.
	r.Record(mk(0))
	r.Record(mk(n))
	r.Record(mk(n))
	waitFor(t, "direct write after recovery", func() bool {
		_, total, _ := raw.QueryLogs(ctx, core.LogFilter{ProjectID: "p1", Page: core.Page{Limit: 1}})
		return total == n+1
	})
	if err := closeRec(t, r); err != nil {
		t.Fatalf("close: %v", err)
	}
	want := float64(n+1) * 0.25
	p, err := bs.GetPool(ctx, core.ScopeProject, "p1")
	if err != nil || p.Spend != want || p.TotalSpend != want || len(p.Windows) != 1 || p.Windows[0].Spend != want {
		t.Fatalf("project budget after replay: %+v (%v), want spend %v", p, err, want)
	}
	rows, _, err := rs.DailySpend(ctx, core.DailyQuery{Kind: core.DailyProject, GroupBy: []string{"project"}})
	if err != nil || len(rows) != 1 || rows[0].ProjectID != "p1" || rows[0].Requests != n+1 || rows[0].Spend != want {
		t.Fatalf("project rollup after replay: %+v (%v)", rows, err)
	}
	if stats := r.Stats(); stats.Dropped != 0 || stats.Replayed < n {
		t.Fatalf("recorder stats: %+v", stats)
	}
}
