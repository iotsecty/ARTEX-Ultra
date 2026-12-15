package db

import (
	"database/sql"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// quoteIdent quotes an identifier for the generated scratch-database names.
// The names are built from digits and underscores, so this is belt-and-braces.
func quoteIdent(name string) string {
	return `"` + strings.ReplaceAll(name, `"`, `""`) + `"`
}

// scratchDatabase creates a throwaway database on the server named by the test
// DSN and returns its DSN. Schema tests re-run db/schema.sql and drop objects,
// so they must never touch the shared database other packages use. It skips
// (like every other DB test) when PostgreSQL is not configured/reachable.
func scratchDatabase(t *testing.T) string {
	t.Helper()
	base := testDSN(t)
	u, err := url.Parse(base)
	if err != nil || (u.Scheme != "postgres" && u.Scheme != "postgresql") {
		t.Skipf("unsupported test DSN (need a postgres:// URL): %v", err)
	}
	adminDSN := *u
	adminDSN.Path = "/postgres"
	admin, err := sql.Open("pgx", adminDSN.String())
	if err != nil {
		t.Skipf("postgres unavailable (%v) — skipping", err)
	}
	if err := admin.Ping(); err != nil {
		_ = admin.Close()
		t.Skipf("postgres unavailable (%v) — skipping", err)
	}
	name := fmt.Sprintf("artex_schema_%d_%d", os.Getpid(), time.Now().UnixNano())
	if _, err := admin.Exec(`CREATE DATABASE ` + quoteIdent(name)); err != nil {
		_ = admin.Close()
		t.Fatalf("create scratch database: %v", err)
	}
	t.Cleanup(func() {
		// FORCE terminates leftovers; a failed drop must not hide the test result.
		if _, err := admin.Exec(`DROP DATABASE IF EXISTS ` + quoteIdent(name) + ` WITH (FORCE)`); err != nil {
			t.Logf("drop scratch database %s: %v", name, err)
		}
		_ = admin.Close()
	})
	target := *u
	target.Path = "/" + name
	return target.String()
}

func openScratch(t *testing.T, dsn string) *sql.DB {
	t.Helper()
	d, err := sql.Open("pgx", dsn)
	if err != nil {
		t.Fatalf("open scratch database: %v", err)
	}
	t.Cleanup(func() { _ = d.Close() })
	return d
}

func requireTable(t *testing.T, d *sql.DB, table string) {
	t.Helper()
	var n int
	if err := d.QueryRow(`SELECT count(*) FROM information_schema.tables
		WHERE table_schema='public' AND table_name=$1`, table).Scan(&n); err != nil {
		t.Fatal(err)
	}
	if n != 1 {
		t.Fatalf("table %s is missing after schema apply", table)
	}
}

func requireColumn(t *testing.T, d *sql.DB, table, column string) {
	t.Helper()
	var n int
	if err := d.QueryRow(`SELECT count(*) FROM information_schema.columns
		WHERE table_schema='public' AND table_name=$1 AND column_name=$2`, table, column).Scan(&n); err != nil {
		t.Fatal(err)
	}
	if n != 1 {
		t.Fatalf("column %s.%s is missing after schema apply", table, column)
	}
}

// TestSchemaSQLAppliesTwiceIdempotently covers the startup contract README
// documents: db/schema.sql runs on every boot, so a second consecutive run on a
// populated database must neither fail nor destroy or duplicate existing rows.
func TestSchemaSQLAppliesTwiceIdempotently(t *testing.T) {
	dsn := scratchDatabase(t)
	d := openScratch(t, dsn)

	if _, err := d.Exec(schemaSQL); err != nil {
		t.Fatalf("first schema apply: %v", err)
	}
	var companyID, expID, taskID int64
	if err := d.QueryRow(`INSERT INTO companies(name, nkey) VALUES('Idempotent Co','idempotent-co') RETURNING id`).Scan(&companyID); err != nil {
		t.Fatal(err)
	}
	if err := d.QueryRow(`INSERT INTO assets(type, company_id, domain, root_domain)
		VALUES('root_domain', $1, 'idempotent.example', 'idempotent.example') RETURNING id`, companyID).Scan(new(int64)); err != nil {
		t.Fatal(err)
	}
	if err := d.QueryRow(`INSERT INTO explorations(description, goal) VALUES('idempotent task','keep this row') RETURNING id`).Scan(&expID); err != nil {
		t.Fatal(err)
	}
	if err := d.QueryRow(`INSERT INTO tasks(description, goal, exploration_id, status)
		VALUES('idempotent task','keep this row',$1,'done') RETURNING id`, expID).Scan(&taskID); err != nil {
		t.Fatal(err)
	}
	if err := d.QueryRow(`INSERT INTO activity(exploration_id, worker, kind, summary)
		VALUES($1,'planner','text','keep this activity') RETURNING id`, expID).Scan(new(int64)); err != nil {
		t.Fatal(err)
	}

	if _, err := d.Exec(schemaSQL); err != nil {
		t.Fatalf("second schema apply (startup re-run): %v", err)
	}

	// Data written between the two startups survives the re-run unchanged.
	var desc, name string
	var queued, coverage bool
	var heartbeat int
	if err := d.QueryRow(`SELECT description, name, queued, coverage_enabled, plan_heartbeat_seconds
		FROM tasks WHERE id=$1`, taskID).Scan(&desc, &name, &queued, &coverage, &heartbeat); err != nil {
		t.Fatalf("task row lost across re-apply: %v", err)
	}
	if desc != "idempotent task" || name != "" || queued || !coverage || heartbeat != 300 {
		t.Fatalf("task row/defaults changed across re-apply: desc=%q name=%q queued=%v coverage=%v heartbeat=%d",
			desc, name, queued, coverage, heartbeat)
	}
	var companies int
	if err := d.QueryRow(`SELECT count(*) FROM companies WHERE nkey='idempotent-co'`).Scan(&companies); err != nil || companies != 1 {
		t.Fatalf("company row count=%d err=%v, want exactly 1 after re-apply", companies, err)
	}
	var activities int
	if err := d.QueryRow(`SELECT count(*) FROM activity WHERE exploration_id=$1`, expID).Scan(&activities); err != nil || activities != 1 {
		t.Fatalf("activity row count=%d err=%v, want exactly 1 after re-apply", activities, err)
	}

	// The additive columns and tables the current release relies on are present.
	for _, tc := range []struct{ table, column string }{
		{"assets", "company_source"},
		{"tasks", "queued"},
		{"tasks", "queue_mode"},
		{"tasks", "archived_at"},
		{"exploration_nodes", "content_version"},
		{"exploration_nodes", "cold_since_round"},
		{"activity", "metadata"},
		{"activity", "main_seg"},
		{"llm_profiles", "pool_exclude"},
		{"llm_profiles", "retry_stream_attempts"},
		{"sec_sources", "cursor_at"},
		{"sec_sources", "auth_token"},
	} {
		requireColumn(t, d, tc.table, tc.column)
	}
	for _, table := range []string{"task_archives", "task_templates", "agent_triggers", "sec_lab_scenarios", "sec_release_packages"} {
		requireTable(t, d, table)
	}
}

// TestSchemaUpgradesPreviousReleaseDatabase starts from the pre-release shape in
// testdata/schema_prev_release.sql, writes rows with the old semantics, then runs
// the real Open path (schema + seeds). It pins the additive upgrade: rows are
// preserved, one-time backfills run, recreated constraints allow the new values
// and the new seeds are present.
func TestSchemaUpgradesPreviousReleaseDatabase(t *testing.T) {
	dsn := scratchDatabase(t)
	legacy, err := os.ReadFile(filepath.Join("testdata", "schema_prev_release.sql"))
	if err != nil {
		t.Fatalf("read legacy schema fixture: %v", err)
	}
	old := openScratch(t, dsn)
	if _, err := old.Exec(string(legacy)); err != nil {
		t.Fatalf("apply previous-release schema: %v", err)
	}

	var companyID, assetID, expID, taskID, activityID, enabledProfileID, disabledProfileID, sourceID int64
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	must(old.QueryRow(`INSERT INTO companies(name, nkey) VALUES('Legacy Co','legacy-co') RETURNING id`).Scan(&companyID))
	must(old.QueryRow(`INSERT INTO assets(type, company_id, domain, root_domain)
		VALUES('root_domain', $1, 'legacy.example', 'legacy.example') RETURNING id`, companyID).Scan(&assetID))
	must(old.QueryRow(`INSERT INTO llm_profiles(name, format, model, reasoning_effort)
		VALUES('legacy-thinking','anthropic','claude-legacy','low') RETURNING id`).Scan(&enabledProfileID))
	must(old.QueryRow(`INSERT INTO llm_profiles(name, format, model, reasoning_effort)
		VALUES('legacy-off','anthropic','claude-legacy','off') RETURNING id`).Scan(&disabledProfileID))
	must(old.QueryRow(`INSERT INTO explorations(description, goal) VALUES('legacy task','legacy goal') RETURNING id`).Scan(&expID))
	must(old.QueryRow(`INSERT INTO tasks(description, goal, exploration_id, status, llm_profile_id)
		VALUES('legacy task','legacy goal',$1,'done',NULL) RETURNING id`, expID).Scan(&taskID))
	must(old.QueryRow(`INSERT INTO activity(exploration_id, worker, kind, summary)
		VALUES($1,'planner','text','legacy activity') RETURNING id`, expID).Scan(&activityID))
	must(old.QueryRow(`INSERT INTO sec_sources(name, source_type) VALUES('legacy feed','http') RETURNING id`).Scan(&sourceID))
	_ = old.Close()

	opened, err := Open(dsn)
	if err != nil {
		t.Fatalf("upgrade previous-release database: %v", err)
	}
	t.Cleanup(func() { _ = opened.Close() })

	// Legacy rows are preserved and the new task columns carry their defaults.
	var desc, name, queueMode string
	var queued, coverage bool
	var heartbeat int
	if err := opened.QueryRow(`SELECT description, name, queue_mode, queued, coverage_enabled, plan_heartbeat_seconds
		FROM tasks WHERE id=$1`, taskID).Scan(&desc, &name, &queueMode, &queued, &coverage, &heartbeat); err != nil {
		t.Fatalf("legacy task row lost during upgrade: %v", err)
	}
	if desc != "legacy task" || name != "" || queueMode != "" || queued || !coverage || heartbeat != 300 {
		t.Fatalf("legacy task migrated to unexpected defaults: desc=%q name=%q queue_mode=%q queued=%v coverage=%v heartbeat=%d",
			desc, name, queueMode, queued, coverage, heartbeat)
	}
	var summary string
	if err := opened.QueryRow(`SELECT summary FROM activity WHERE id=$1`, activityID).Scan(&summary); err != nil || summary != "legacy activity" {
		t.Fatalf("legacy activity migrated incorrectly: summary=%q err=%v", summary, err)
	}

	// company_source is added and backfilled to the conservative 'explicit'.
	var companySource string
	if err := opened.QueryRow(`SELECT company_source FROM assets WHERE id=$1`, assetID).Scan(&companySource); err != nil {
		t.Fatal(err)
	}
	if companySource != "explicit" {
		t.Fatalf("legacy asset company_source=%q, want explicit", companySource)
	}

	// thinking_type is split from the legacy reasoning_effort exactly once.
	var enabledThinking, enabledEffort, disabledThinking, disabledEffort string
	if err := opened.QueryRow(`SELECT thinking_type, reasoning_effort FROM llm_profiles WHERE id=$1`, enabledProfileID).Scan(&enabledThinking, &enabledEffort); err != nil {
		t.Fatal(err)
	}
	if enabledThinking != "enabled" || enabledEffort != "low" {
		t.Fatalf("legacy low effort migrated to thinking=%q effort=%q, want enabled/low", enabledThinking, enabledEffort)
	}
	if err := opened.QueryRow(`SELECT thinking_type, reasoning_effort FROM llm_profiles WHERE id=$1`, disabledProfileID).Scan(&disabledThinking, &disabledEffort); err != nil {
		t.Fatal(err)
	}
	if disabledThinking != "disabled" || disabledEffort != "" {
		t.Fatalf("legacy off effort migrated to thinking=%q effort=%q, want disabled/''", disabledThinking, disabledEffort)
	}

	// Recreated constraints accept the values that postdate the previous release.
	var digestID int64
	if err := opened.QueryRow(`INSERT INTO exploration_nodes(exploration_id, kind, payload, state)
		VALUES($1,'digest','{"text":"cold summary"}','active') RETURNING id`, expID).Scan(&digestID); err != nil {
		t.Fatalf("recreated ck_node_kind rejects digest: %v", err)
	}
	var pausedIntentID int64
	if err := opened.QueryRow(`INSERT INTO exploration_nodes(exploration_id, kind, payload, state)
		VALUES($1,'intent','{"summary":"paused work"}','paused') RETURNING id`, expID).Scan(&pausedIntentID); err != nil {
		t.Fatalf("recreated ck_node_state rejects paused intent: %v", err)
	}
	if _, err := opened.Exec(`INSERT INTO exploration_edges(exploration_id, src_id, dst_id, rel)
		VALUES($1,$2,$3,'covers')`, expID, digestID, pausedIntentID); err != nil {
		t.Fatalf("recreated ck_edge_rel rejects covers: %v", err)
	}
	if _, err := opened.Exec(`UPDATE sec_sources SET source_type='taxii' WHERE id=$1`, sourceID); err != nil {
		t.Fatalf("recreated sec_sources_source_type_check rejects taxii: %v", err)
	}

	// The seeds and tables added since the previous release are present.
	var scenarios int
	if err := opened.QueryRow(`SELECT count(*) FROM sec_lab_scenarios`).Scan(&scenarios); err != nil || scenarios == 0 {
		t.Fatalf("safety-lab scenarios were not seeded on upgrade: count=%d err=%v", scenarios, err)
	}
	var builtinCount int
	if err := opened.QueryRow(`SELECT count(*) FROM agents WHERE builtin`).Scan(&builtinCount); err != nil || builtinCount != len(builtinAgents) {
		t.Fatalf("builtin agents after upgrade=%d err=%v, want %d", builtinCount, err, len(builtinAgents))
	}
	for _, table := range []string{"task_archives", "task_templates", "sec_release_packages"} {
		requireTable(t, opened.DB, table)
	}
}
