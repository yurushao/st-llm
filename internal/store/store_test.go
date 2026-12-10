package store

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"stllm/internal/core"
)

func openTest(t testing.TB, url string) core.Store {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	st, err := Open(ctx, url)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	t.Cleanup(func() { st.Close() })
	return st
}

func TestSQLiteMemory(t *testing.T) {
	runSuite(t, openTest(t, "sqlite://:memory:"))
}

func TestSQLiteFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "nested", "dir", "stllm.db")
	runSuite(t, openTest(t, "sqlite://"+path))

	info, err := os.Stat(filepath.Dir(path))
	must(t, err)
	if perm := info.Mode().Perm(); perm != 0o700 {
		t.Fatalf("parent dir perm = %o, want 700", perm)
	}
	info, err = os.Stat(path)
	must(t, err)
	if perm := info.Mode().Perm(); perm != 0o600 {
		t.Fatalf("db file perm = %o, want 600", perm)
	}
}

// The *NoReturning tests force the "select existing, insert, verify" WriteSpend path that
// MySQL uses, so it is exercised even when no MySQL server is available.
func TestSQLiteMemoryNoReturning(t *testing.T) {
	st := openTest(t, "sqlite://:memory:")
	st.(*Store).noReturning = true
	runSuite(t, st)
}

func TestSQLiteFileNoReturning(t *testing.T) {
	st := openTest(t, "sqlite://"+filepath.Join(t.TempDir(), "stllm.db"))
	st.(*Store).noReturning = true
	runSuite(t, st)
}

func TestPostgresNoReturning(t *testing.T) {
	url := os.Getenv("STLLM_TEST_POSTGRES_URL")
	if url == "" {
		t.Skip("STLLM_TEST_POSTGRES_URL not set")
	}
	st := openTest(t, url)
	st.(*Store).noReturning = true
	runSuite(t, st)
}

func TestPostgres(t *testing.T) {
	url := os.Getenv("STLLM_TEST_POSTGRES_URL")
	if url == "" {
		t.Skip("STLLM_TEST_POSTGRES_URL not set")
	}
	st := openTest(t, url)
	runSuite(t, st)
	testUpgradeFromV4(t, st.(*Store))
	t.Run("UpgradeFromV5", func(t *testing.T) { testUpgradeFromV5(t, st.(*Store)) })
	testConcurrentOpen(t, url)
}

func TestMySQL(t *testing.T) {
	url := os.Getenv("STLLM_TEST_MYSQL_URL")
	if url == "" {
		t.Skip("STLLM_TEST_MYSQL_URL not set")
	}
	st := openTest(t, url)
	runSuite(t, st)
	testUpgradeFromV4(t, st.(*Store))
	t.Run("UpgradeFromV5", func(t *testing.T) { testUpgradeFromV5(t, st.(*Store)) })
	testConcurrentOpen(t, url)
}

// testConcurrentOpen simulates several replicas starting (and migrating) at once.
func testConcurrentOpen(t *testing.T, url string) {
	t.Helper()
	// Drop everything so the migrations really race from scratch.
	s := openTest(t, url).(*Store)
	for _, tbl := range append([]string{"stllm_schema_migrations"}, allTables...) {
		if _, err := s.w.ExecContext(context.Background(), "DROP TABLE IF EXISTS "+tbl); err != nil {
			t.Fatalf("drop %s: %v", tbl, err)
		}
	}
	var wg sync.WaitGroup
	errs := make(chan error, 8)
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
			defer cancel()
			st, err := Open(ctx, url)
			if err != nil {
				errs <- err
				return
			}
			defer st.Close()
			errs <- st.Ping(ctx)
		}()
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		if err != nil {
			t.Fatalf("concurrent Open: %v", err)
		}
	}
	var n int
	must(t, s.w.QueryRowContext(context.Background(), "SELECT COUNT(*) FROM stllm_schema_migrations").Scan(&n))
	if n != len(migrations) {
		t.Fatalf("migration rows = %d, want %d", n, len(migrations))
	}
}

func TestSQLiteConcurrentOpenAndReopen(t *testing.T) {
	path := filepath.Join(t.TempDir(), "stllm.db")
	url := "sqlite:" + path // the "sqlite:" + path form
	var wg sync.WaitGroup
	errs := make(chan error, 8)
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			st, err := Open(context.Background(), url)
			if err != nil {
				errs <- err
				return
			}
			errs <- st.Close()
		}()
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		if err != nil {
			t.Fatalf("concurrent Open: %v", err)
		}
	}

	// Data survives a reopen and migrations are idempotent.
	ctx := context.Background()
	st := openTest(t, url)
	must(t, st.CreateKey(ctx, &core.KeyRecord{Hash: "persist"}))
	must(t, st.Close())
	st = openTest(t, url)
	if _, err := st.GetKey(ctx, "persist"); err != nil {
		t.Fatalf("after reopen: %v", err)
	}
	s := st.(*Store)
	var n int
	must(t, s.r.QueryRowContext(ctx, "SELECT COUNT(*) FROM stllm_schema_migrations").Scan(&n))
	if n != len(migrations) {
		t.Fatalf("migration rows = %d, want %d", n, len(migrations))
	}
	var mode string
	must(t, s.w.QueryRowContext(ctx, "PRAGMA journal_mode").Scan(&mode))
	if mode != "wal" {
		t.Fatalf("journal_mode = %q, want wal", mode)
	}
	var sync int
	must(t, s.w.QueryRowContext(ctx, "PRAGMA synchronous").Scan(&sync))
	if sync != 1 {
		t.Fatalf("synchronous = %d, want 1 (NORMAL)", sync)
	}
}

// TestSQLiteReadersDuringWrites checks that readers and a second process-like writer handle
// never surface "database is locked" while the store is under write load.
func TestSQLiteReadersDuringWrites(t *testing.T) {
	path := filepath.Join(t.TempDir(), "stllm.db")
	ctx := context.Background()
	a := openTest(t, "sqlite://"+path)
	b := openTest(t, "sqlite://"+path) // second handle on the same file = another replica/process
	must(t, a.CreateKey(ctx, &core.KeyRecord{Hash: "k1"}))

	var wg sync.WaitGroup
	for w, st := range []core.Store{a, b, a, b} {
		wg.Add(2)
		go func() {
			defer wg.Done()
			for i := 0; i < 40; i++ {
				l := mkLog(fmt.Sprintf("w%d-%d", w, i), base)
				if err := st.WriteSpend(ctx, []core.SpendLog{l}, []core.SpendDelta{{KeyHash: "k1", Cost: 0.5, At: base}}); err != nil {
					t.Errorf("write: %v", err)
					return
				}
			}
		}()
		go func() {
			defer wg.Done()
			for i := 0; i < 40; i++ {
				if _, _, err := st.QueryLogs(ctx, core.LogFilter{}); err != nil {
					t.Errorf("read: %v", err)
					return
				}
				if _, err := st.GetKey(ctx, "k1"); err != nil {
					t.Errorf("read: %v", err)
					return
				}
			}
		}()
	}
	wg.Wait()
	k, err := a.GetKey(ctx, "k1")
	must(t, err)
	if k.Spend != 80 {
		t.Fatalf("spend = %v, want 80", k.Spend)
	}
}

func TestOpenErrors(t *testing.T) {
	ctx := context.Background()
	for _, url := range []string{"", "nonsense", "oracle://x/y", "sqlite://", "mysql://user:secret@/db", "mysql://user:secret@host:3306/"} {
		_, err := Open(ctx, url)
		if err == nil {
			t.Fatalf("Open(%q) should fail", url)
		}
		if strings.Contains(err.Error(), "secret") {
			t.Fatalf("Open(%q) leaked the password: %v", url, err)
		}
	}
	// Unreachable servers fail fast with the caller's deadline and never leak credentials.
	for _, url := range []string{
		"postgres://user:secret@127.0.0.1:1/db?sslmode=disable",
		"mysql://user:secret@127.0.0.1:1/db",
	} {
		cctx, cancel := context.WithTimeout(ctx, 5*time.Second)
		_, err := Open(cctx, url)
		cancel()
		if err == nil {
			t.Fatalf("Open(%q) should fail", url)
		}
		if strings.Contains(err.Error(), "secret") {
			t.Fatalf("Open(%q) leaked the password: %v", url, err)
		}
	}
}

func TestDialectHelpers(t *testing.T) {
	if got := dialectPostgres.rebind("a = ? AND b IN (?, ?)"); got != "a = $1 AND b IN ($2, $3)" {
		t.Fatalf("rebind = %q", got)
	}
	if got := dialectMySQL.rebind("a = ?"); got != "a = ?" {
		t.Fatalf("rebind = %q", got)
	}
	if got := dialectPostgres.values(2, 2); got != "($1,$2),($3,$4)" {
		t.Fatalf("values = %q", got)
	}
	if got := dialectSQLite.values(2, 3); got != "(?,?,?),(?,?,?)" {
		t.Fatalf("values = %q", got)
	}
	if got := likeContains("50%_a!"); got != "%50!%!_a!!%" {
		t.Fatalf("likeContains = %q", got)
	}
	if got := clean("a\x00b\xffc", 0); got != "ab�c" {
		t.Fatalf("clean = %q", got)
	}
	if got := clean("你好世界", 2); got != "你好" {
		t.Fatalf("clean = %q", got)
	}
}

// BenchmarkWriteSpend measures WriteSpend with batches of 100 rows (plus 100 deltas spread
// over 10 keys / 3 teams / 5 users) on a file-backed SQLite database.
func BenchmarkWriteSpend(b *testing.B) {
	ctx := context.Background()
	st := openTest(b, "sqlite://"+filepath.Join(b.TempDir(), "bench.db"))
	for i := 0; i < 10; i++ {
		if err := st.CreateKey(ctx, &core.KeyRecord{Hash: fmt.Sprintf("k%d", i)}); err != nil {
			b.Fatal(err)
		}
	}
	for i := 0; i < 3; i++ {
		if err := st.CreateTeam(ctx, &core.TeamRecord{ID: fmt.Sprintf("t%d", i)}); err != nil {
			b.Fatal(err)
		}
	}
	for i := 0; i < 5; i++ {
		if err := st.CreateUser(ctx, &core.UserRecord{ID: fmt.Sprintf("u%d", i)}); err != nil {
			b.Fatal(err)
		}
	}
	const batch = 100
	logs := make([]core.SpendLog, batch)
	deltas := make([]core.SpendDelta, batch)
	b.ReportAllocs()
	b.ResetTimer()
	for n := 0; n < b.N; n++ {
		at := base.Add(time.Duration(n) * time.Second)
		for i := 0; i < batch; i++ {
			l := mkLog(fmt.Sprintf("b-%d-%d", n, i), at)
			l.KeyHash, l.TeamID, l.UserID = fmt.Sprintf("k%d", i%10), fmt.Sprintf("t%d", i%3), fmt.Sprintf("u%d", i%5)
			l.UserAgent, l.ClientIP, l.Tags = "OpenAI/Python 1.40.0", "10.20.30.40", []string{"prod"}
			logs[i] = l
			deltas[i] = core.SpendDelta{RequestID: l.RequestID, KeyHash: l.KeyHash, TeamID: l.TeamID, UserID: l.UserID, Cost: l.Cost, At: at}
		}
		if err := st.WriteSpend(ctx, logs, deltas); err != nil {
			b.Fatal(err)
		}
	}
	b.StopTimer()
	b.ReportMetric(float64(b.N*batch)/b.Elapsed().Seconds(), "rows/s")
}
