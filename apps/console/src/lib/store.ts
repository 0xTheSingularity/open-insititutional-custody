/**
 * The console's private SQLite store (`console.sqlite` in
 * `OIC_CONSOLE_STATE_DIR`): setup metadata, console identity, case
 * assignments, policy drafts, migration manifests and freshness thresholds.
 *
 * Use: `const db = openStore(dir)`, run statements (wrap writes in
 * `BEGIN IMMEDIATE` … `COMMIT`), then `db.close()`. The directory is created
 * mode 0700 and the file mode 0600. Opening creates missing tables and, while
 * no account exists, the one-time `bootstrap-code` file (`auth.ts`). Corrupt
 * storage throws; callers must report it rather than replace the file.
 */
import { chmodSync, mkdirSync } from "node:fs";
import { join } from "node:path";
import { DatabaseSync } from "node:sqlite";
import { migrateAuth } from "./auth";

export function openStore(directory: string): DatabaseSync {
  mkdirSync(directory, { recursive: true, mode: 0o700 });
  chmodSync(directory, 0o700);
  const path = join(directory, "console.sqlite");
  const db = new DatabaseSync(path);
  try {
    chmodSync(path, 0o600);
    db.exec(
      `PRAGMA busy_timeout = 5000; PRAGMA synchronous = FULL;
       CREATE TABLE IF NOT EXISTS setup (id INTEGER PRIMARY KEY CHECK(id = 1), value TEXT NOT NULL);
       CREATE TABLE IF NOT EXISTS records (kind TEXT NOT NULL, id TEXT NOT NULL, value TEXT NOT NULL,
         revision INTEGER NOT NULL, PRIMARY KEY (kind, id));`,
    );
    db.prepare("INSERT OR IGNORE INTO setup (id, value) VALUES (1, ?)").run(
      JSON.stringify({ revision: 0, workspace_name: null, inventory: [], updated_at: 0 }),
    );
    migrateAuth(db, directory);
    return db;
  } catch (error) {
    db.close();
    throw error;
  }
}

/** Read one JSON record of `kind`, or null. */
export function getRecord<T>(db: DatabaseSync, kind: string, id: string): { value: T; revision: number } | null {
  const row = db.prepare("SELECT value, revision FROM records WHERE kind = ? AND id = ?").get(kind, id) as
    | { value: string; revision: number }
    | undefined;
  return row ? { value: JSON.parse(row.value) as T, revision: row.revision } : null;
}

/** Every record of `kind`, ordered by ID. */
export function listRecords<T>(db: DatabaseSync, kind: string): { id: string; value: T; revision: number }[] {
  return (
    db.prepare("SELECT id, value, revision FROM records WHERE kind = ? ORDER BY id").all(kind) as {
      id: string;
      value: string;
      revision: number;
    }[]
  ).map((row) => ({ id: row.id, value: JSON.parse(row.value) as T, revision: row.revision }));
}

/**
 * Write a record if its stored revision still equals `baseRevision` (0 for a
 * new record) and return the new revision. Returns null on a stale base so
 * the caller can answer 409; call inside `BEGIN IMMEDIATE`.
 */
export function putRecord(db: DatabaseSync, kind: string, id: string, value: unknown, baseRevision: number): number | null {
  const current = getRecord(db, kind, id)?.revision ?? 0;
  if (current !== baseRevision) return null;
  db.prepare(
    "INSERT INTO records (kind, id, value, revision) VALUES (?, ?, ?, ?) ON CONFLICT(kind, id) DO UPDATE SET value = excluded.value, revision = excluded.revision",
  ).run(kind, id, JSON.stringify(value), current + 1);
  return current + 1;
}
