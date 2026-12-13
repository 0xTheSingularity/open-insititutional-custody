use crate::IntentRecord;
use oic_domain_types::*;
use parking_lot::Mutex;
use rusqlite::{Connection, OptionalExtension, params};
use std::path::Path;

/// Intake store for intents and configuration records. The authority and
/// signer ledgers remain separate stores with their own fencing and
/// issuance contracts.
///
/// Intent records (intents, candidates, approval grants) and destination
/// records are Class C (RFC 0003 §8.1). [`ApiStore::open_sealed`] stores
/// every `body`, together with its id, as `oic_at_rest::seal_line` hex under
/// [`SEALED_BODY_PURPOSE`], and keys each row by a keyed tag
/// `HMAC-SHA256(index key, kind || 0 || id)` instead of the id, because an
/// intent id is part of the intent (Class P receipts carry only its hash).
/// The index key is random, stored sealed in `api_index`. Kinds, the
/// institution binding and vault grants (credential and vault ids) stay in
/// clear. A sealed store refuses a plaintext body and [`ApiStore::open`]
/// refuses a sealed one, both at open. Both turn on `secure_delete`, so
/// SQLite zeroes the pages a replaced body frees.
pub struct ApiStore {
    db: Mutex<Connection>,
    institution: InstitutionId,
    environment: EnvironmentId,
    key: Option<Sealing>,
}

/// The at-rest key and the row-tag key it protects.
struct Sealing {
    key: oic_at_rest::AtRestKey,
    index: zeroize::Zeroizing<[u8; 32]>,
}

/// Purpose label authenticated into every sealed record body.
pub const SEALED_BODY_PURPOSE: &str = "OIC/AT_REST/api-record/v1";
/// Purpose label of the sealed row-tag key in `api_index`.
const INDEX_PURPOSE: &str = "OIC/AT_REST/api-index-key/v1";
/// The `kind` that tags rows of `api_intents`.
const INTENT: &str = "intent";

/// SQL `LIKE` pattern of a sealed body: the hex of "OIC/SEALED".
const SEALED_LIKE: &str = "4f49432f5345414c4544%";

/// What a multi-record write requires of the store, checked inside the
/// write's transaction.
pub(crate) enum Guard {
    /// `(kind, id)` holds exactly `body` (`None`: no record).
    Record { kind: String, id: String, body: Option<String> },
    /// The records of `kind` whose body `matches` are exactly `bodies`
    /// (by id): none changed, appeared or vanished.
    Matching { kind: String, matches: fn(&str) -> bool, bodies: Vec<(String, String)> },
}

impl Guard {
    /// Require `(kind, id)` to hold `value` (`None`: no record).
    pub(crate) fn new<T: serde::Serialize>(kind: &str, id: &str, value: Option<&T>) -> OicResult<Self> {
        Ok(Self::Record { kind: kind.into(), id: id.into(), body: value.map(serde_json::to_string).transpose().map_err(storage)? })
    }

    /// Require the records of `kind` that `matches` to be exactly
    /// `records` (`(id, value)` pairs, as read).
    pub(crate) fn matching<T: serde::Serialize>(kind: &str, matches: fn(&str) -> bool, records: &[(&str, &T)]) -> OicResult<Self> {
        let mut bodies = records.iter().map(|(id, v)| Ok((id.to_string(), serde_json::to_string(v).map_err(storage)?))).collect::<OicResult<Vec<_>>>()?;
        bodies.sort();
        Ok(Self::Matching { kind: kind.into(), matches, bodies })
    }
}


/// Convert database or serialization failures to `AuthorityUnavailable`.
fn storage(error: impl std::fmt::Display) -> OicError {
    OicError::new(
        ErrorCode::AuthorityUnavailable,
        format!("API store: {error}"),
    )
}

impl ApiStore {
    /// Open or initialize a SQLite intake store bound to one institution and
    /// environment. Creates its tables and requests WAL with full synchronization.
    /// Returns `ScopeMismatch` for an existing database with another binding;
    /// database setup errors return `AuthorityUnavailable`.
    pub fn open(
        path: impl AsRef<Path>,
        institution: InstitutionId,
        environment: EnvironmentId,
    ) -> OicResult<Self> {
        Self::open_keyed(path.as_ref(), institution, environment, None)
    }

    /// As [`ApiStore::open`], with every record body sealed under `key`.
    /// Refuses (`RecoveryRequired`) a database that holds a plaintext body;
    /// [`ApiStore::seal_in_place`] migrates one. A body sealed under another
    /// key fails when it is read (`RecoveryRequired`). Test:
    /// `tests/http_flow.rs::sealed_store_hides_class_c_bodies_and_migrates_in_place`.
    pub fn open_sealed(
        path: impl AsRef<Path>,
        institution: InstitutionId,
        environment: EnvironmentId,
        key: oic_at_rest::AtRestKey,
    ) -> OicResult<Self> {
        Self::open_keyed(path.as_ref(), institution, environment, Some(key))
    }

    fn open_keyed(
        path: &Path,
        institution: InstitutionId,
        environment: EnvironmentId,
        key: Option<oic_at_rest::AtRestKey>,
    ) -> OicResult<Self> {
        let db = Connection::open(path).map_err(storage)?;
        db.busy_timeout(std::time::Duration::from_secs(5))
            .map_err(storage)?;
        db.execute_batch("PRAGMA journal_mode=WAL; PRAGMA synchronous=FULL; PRAGMA secure_delete=ON;
            CREATE TABLE IF NOT EXISTS api_scope (singleton INTEGER PRIMARY KEY CHECK(singleton=1), institution TEXT NOT NULL, environment TEXT NOT NULL);
            CREATE TABLE IF NOT EXISTS api_intents (id TEXT PRIMARY KEY, body TEXT NOT NULL);
            CREATE TABLE IF NOT EXISTS api_records (kind TEXT NOT NULL, id TEXT NOT NULL, body TEXT NOT NULL, PRIMARY KEY (kind, id));
            CREATE TABLE IF NOT EXISTS api_vault_grants (credential TEXT NOT NULL, vault TEXT NOT NULL, PRIMARY KEY (credential, vault));
            CREATE TABLE IF NOT EXISTS api_index (singleton INTEGER PRIMARY KEY CHECK(singleton=1), sealed TEXT NOT NULL);")
            .map_err(storage)?;
        db.execute(
            "INSERT INTO api_scope VALUES (1,?1,?2) ON CONFLICT(singleton) DO NOTHING",
            params![institution.as_str(), environment.as_str()],
        )
        .map_err(storage)?;
        let (stored_institution, stored_environment): (String, String) = db
            .query_row(
                "SELECT institution,environment FROM api_scope WHERE singleton=1",
                [],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .map_err(storage)?;
        if stored_institution != institution.as_str() || stored_environment != environment.as_str()
        {
            return Err(OicError::scope(
                "API database belongs to another institution/environment",
            ));
        }
        let sealed_rows = count(&db, "LIKE")?;
        let plain_rows = count(&db, "NOT LIKE")?;
        // A sealed store has its row-tag key from its first sealed open,
        // before any record exists.
        let has_index: bool = db.query_row("SELECT count(*) FROM api_index", [], |r| r.get::<_, i64>(0)).map_err(storage)? > 0;
        match (&key, sealed_rows, plain_rows) {
            (Some(_), _, plain) if plain > 0 => {
                return Err(OicError::new(ErrorCode::RecoveryRequired, "API database holds plaintext records but is opened sealed; run the at-rest migration"))
            }
            (None, sealed, _) if sealed > 0 || has_index => {
                return Err(OicError::new(ErrorCode::RecoveryRequired, "API database is sealed; open it with its at-rest key"))
            }
            _ => {}
        }
        let key = match key {
            // An empty sealed store gets its row-tag key now; one with
            // sealed rows must already have it.
            Some(key) => {
                let index = index_key(&db, &key, sealed_rows == 0)?;
                Some(Sealing { key, index })
            }
            None => None,
        };
        Ok(Self {
            db: Mutex::new(db),
            institution,
            environment,
            key,
        })
    }

    /// One-shot migration: seal every plaintext row of the database at
    /// `path` under `key` (body sealed with its id, id replaced by its tag),
    /// in one SQLite transaction (a crash leaves all rows as they were, and
    /// running it again finishes it), then checkpoint the WAL and `VACUUM`,
    /// so no page or WAL frame keeps the old plaintext. Rows already sealed
    /// must open under `key` (`RecoveryRequired` otherwise). Returns how
    /// many rows it sealed.
    pub fn seal_in_place(path: impl AsRef<Path>, key: &oic_at_rest::AtRestKey) -> OicResult<usize> {
        let path = path.as_ref();
        let mut db = Connection::open(path).map_err(storage)?;
        db.busy_timeout(std::time::Duration::from_secs(5)).map_err(storage)?;
        db.execute_batch("PRAGMA journal_mode=WAL; PRAGMA synchronous=FULL; PRAGMA secure_delete=ON;").map_err(storage)?;
        let tx = db.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate).map_err(storage)?;
        tx.execute_batch("CREATE TABLE IF NOT EXISTS api_index (singleton INTEGER PRIMARY KEY CHECK(singleton=1), sealed TEXT NOT NULL);")
            .map_err(storage)?;
        // Only a database that has been sealed has a row-tag key: its first
        // sealed open, or a migration that committed, created it. Every row
        // of such a database must be a sealed record.
        let was_sealed: bool = tx.query_row("SELECT count(*) FROM api_index", [], |r| r.get::<_, i64>(0)).map_err(storage)? > 0;
        let index = index_key(&tx, key, true)?;
        let mut sealed = 0;
        for (table, kind_column) in [("api_intents", None), ("api_records", Some("kind"))] {
            let rows: Vec<(i64, String, String, String)> = {
                let kind = kind_column.unwrap_or("'intent'");
                let mut stmt = tx.prepare(&format!("SELECT rowid, {kind}, id, body FROM {table}")).map_err(storage)?;
                let rows = stmt.query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?))).map_err(storage)?;
                rows.collect::<Result<_, _>>().map_err(storage)?
            };
            for (rowid, kind, id, body) in rows {
                if oic_at_rest::is_sealed_line(body.as_bytes()) {
                    let (plain_id, _) = open_body(key, &body)?;
                    if tag(&index, &kind, &plain_id) != id {
                        return Err(OicError::new(ErrorCode::RecoveryRequired, format!("sealed {kind} row is filed under another tag")));
                    }
                    continue;
                }
                if was_sealed {
                    return Err(OicError::new(ErrorCode::RecoveryRequired, format!("sealed API database holds a {kind} row that is not a sealed record")));
                }
                let line = seal_body(key, &id, &body)?;
                tx.execute(&format!("UPDATE {table} SET id=?1, body=?2 WHERE rowid=?3"), params![tag(&index, &kind, &id), line, rowid]).map_err(storage)?;
                sealed += 1;
            }
        }
        tx.commit().map_err(storage)?;
        truncate_wal(&db, path)?;
        db.execute_batch("VACUUM;").map_err(storage)?;
        truncate_wal(&db, path)?;
        Ok(sealed)
    }

    /// The stored row key of `(kind, id)`: its tag when sealed.
    fn row(&self, kind: &str, id: &str) -> String {
        match &self.key {
            Some(s) => tag(&s.index, kind, id),
            None => id.to_string(),
        }
    }

    /// The stored form of the body of row `id` serialized as `plain`.
    fn encode(&self, id: &str, plain: String) -> OicResult<String> {
        match &self.key {
            Some(s) => seal_body(&s.key, id, &plain),
            None => Ok(plain),
        }
    }

    /// The id (when sealed) and serialized body a stored body holds.
    fn decode_row(&self, stored: String) -> OicResult<(Option<String>, String)> {
        match &self.key {
            Some(s) => open_body(&s.key, &stored).map(|(id, body)| (Some(id), body)),
            None if oic_at_rest::is_sealed_line(stored.as_bytes()) => {
                Err(OicError::new(ErrorCode::RecoveryRequired, "API record is sealed; open the store with its at-rest key"))
            }
            None => Ok((None, stored)),
        }
    }

    /// The serialized body stored in the row read for `id`. A sealed body must
    /// carry `id`, so a body moved to another record's row is
    /// `RecoveryRequired`, never returned as that record.
    fn decode_for(&self, id: &str, stored: String) -> OicResult<String> {
        match self.decode_row(stored)? {
            (Some(sealed_id), _) if sealed_id != id => Err(OicError::new(ErrorCode::RecoveryRequired, "sealed API record is filed under another record's row")),
            (_, body) => Ok(body),
        }
    }

    /// Inside `tx`: `Conflict` unless every guard holds, comparing decrypted
    /// bodies (a sealed store gives every write a fresh ciphertext).
    fn check_guards(&self, tx: &rusqlite::Transaction<'_>, guards: &[Guard]) -> OicResult<()> {
        let conflict = |kind: &str, what: &str| OicError::new(ErrorCode::Conflict, format!("{kind} {what} changed concurrently; read its current state"));
        for g in guards {
            match g {
                Guard::Record { kind, id, body } => {
                    let stored: Option<String> =
                        tx.query_row("SELECT body FROM api_records WHERE kind=?1 AND id=?2", params![kind, self.row(kind, id)], |row| row.get(0)).optional().map_err(storage)?;
                    let held = stored.map(|b| self.decode_for(id, b)).transpose()?;
                    if held != *body {
                        return Err(conflict(kind, id));
                    }
                }
                Guard::Matching { kind, matches, bodies } => {
                    let mut held = Vec::new();
                    for (id, body) in self.rows_in(tx, kind)? {
                        if matches(&body) {
                            held.push((id, body));
                        }
                    }
                    held.sort();
                    if held != *bodies {
                        return Err(conflict(kind, "records"));
                    }
                }
            }
        }
        Ok(())
    }

    /// Inside `tx`: every record of `kind` as `(id, decrypted body)`.
    fn rows_in(&self, tx: &rusqlite::Transaction<'_>, kind: &str) -> OicResult<Vec<(String, String)>> {
        let mut stmt = tx.prepare("SELECT id, body FROM api_records WHERE kind=?1").map_err(storage)?;
        let rows = stmt.query_map(params![kind], |row| Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?))).map_err(storage)?;
        rows.map(|r| {
            let (row_id, stored) = r.map_err(storage)?;
            let (id, body) = self.decode_row(stored)?;
            Ok((id.unwrap_or(row_id), body))
        })
        .collect()
    }

    /// Inside `tx`: replace every record of `kind` but `except` for which
    /// `update` returns a new value.
    fn update_others_in<T: serde::Serialize + serde::de::DeserializeOwned>(&self, tx: &rusqlite::Transaction<'_>, kind: &str, except: &str, update: impl Fn(T) -> Option<T>) -> OicResult<()> {
        for (other_id, body) in self.rows_in(tx, kind)? {
            if other_id == except {
                continue;
            }
            let value: T = serde_json::from_str(&body).map_err(|_| OicError::new(ErrorCode::RecoveryRequired, format!("API {kind} record is corrupt")))?;
            if let Some(updated) = update(value) {
                let updated = serde_json::to_string(&updated).map_err(storage)?;
                if !self.swap(tx, "api_records", "kind=?1 AND id=?2", &[&kind, &self.row(kind, &other_id)], &other_id, &body, &updated)? {
                    return Err(OicError::new(ErrorCode::Conflict, format!("{kind} {other_id} changed concurrently; read its current state")));
                }
            }
        }
        Ok(())
    }

    /// Inside `tx`: replace the body selected by `select` (whose plaintext
    /// must equal `old`) with `new`, updating only the exact stored row
    /// read. Returns whether it swapped. Comparing plaintext keeps
    /// compare-and-swap working when sealing gives every write a fresh
    /// ciphertext.
    fn swap(&self, tx: &rusqlite::Transaction<'_>, table: &str, filter: &str, args: &[&dyn rusqlite::ToSql], id: &str, old: &str, new: &str) -> OicResult<bool> {
        let stored: Option<(i64, String)> = tx
            .query_row(&format!("SELECT rowid, body FROM {table} WHERE {filter}"), args, |r| Ok((r.get(0)?, r.get(1)?)))
            .optional()
            .map_err(storage)?;
        let Some((rowid, stored)) = stored else { return Ok(false) };
        if self.decode_for(id, stored.clone())? != old {
            return Ok(false);
        }
        let updated = tx
            .execute(&format!("UPDATE {table} SET body=?1 WHERE rowid=?2 AND body=?3"), params![self.encode(id, new.to_string())?, rowid, stored])
            .map_err(storage)?;
        Ok(updated == 1)
    }

    /// Reject an authority binding different from this store's institution or
    /// environment with `ScopeMismatch`.
    pub(crate) fn check_scope(
        &self,
        institution: &InstitutionId,
        environment: &EnvironmentId,
    ) -> OicResult<()> {
        if institution != &self.institution || environment != &self.environment {
            return Err(OicError::scope("API store and authority scopes differ"));
        }
        Ok(())
    }

    /// Load an intent by ID. Returns `NotFound` if absent, `RecoveryRequired`
    /// if its JSON is corrupt, or `AuthorityUnavailable` on a database error.
    pub fn get(&self, id: &IntentId) -> OicResult<IntentRecord> {
        let body: Option<String> = self
            .db
            .lock()
            .query_row(
                "SELECT body FROM api_intents WHERE id=?1",
                [self.row(INTENT, id.as_str())],
                |row| row.get(0),
            )
            .optional()
            .map_err(storage)?;
        let body = self.decode_for(id.as_str(), body.ok_or_else(|| OicError::new(ErrorCode::NotFound, "intent"))?)?;
        serde_json::from_str(&body).map_err(|_| OicError::new(ErrorCode::RecoveryRequired, "API intent record is corrupt"))
    }

    /// Insert an intent record or return the existing record for the same intent.
    /// Existing candidate and dispatch state are preserved. A different intent
    /// body under the same ID returns `Conflict`; serialization, database, and
    /// record-read errors propagate.
    pub(crate) fn insert(&self, record: &IntentRecord) -> OicResult<IntentRecord> {
        let id = record.intent.intent_id.as_str();
        let body = self.encode(id, serde_json::to_string(record).map_err(storage)?)?;
        self.db
            .lock()
            .execute(
                "INSERT INTO api_intents (id,body) VALUES (?1,?2) ON CONFLICT(id) DO NOTHING",
                params![self.row(INTENT, id), body],
            )
            .map_err(storage)?;
        let existing = self.get(&record.intent.intent_id)?;
        if existing.intent != record.intent {
            return Err(OicError::new(
                ErrorCode::Conflict,
                "intent id already has a different body",
            ));
        }
        Ok(existing)
    }

    /// Compare-and-swap prevents two API processes from dropping approvals or
    /// starting two coordinators. Dispatch is committed before any signer call.
    /// Returns `Conflict` if the old record is absent or no longer matches;
    /// serialization and database errors return `AuthorityUnavailable`.
    pub(crate) fn replace(&self, old: &IntentRecord, new: &IntentRecord) -> OicResult<()> {
        let old_body = serde_json::to_string(old).map_err(storage)?;
        let new_body = serde_json::to_string(new).map_err(storage)?;
        let mut db = self.db.lock();
        let tx = db.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate).map_err(storage)?;
        let id = old.intent.intent_id.as_str();
        let swapped = self.swap(&tx, "api_intents", "id=?1", &[&self.row(INTENT, id)], id, &old_body, &new_body)?;
        tx.commit().map_err(storage)?;
        if !swapped {
            return Err(OicError::new(
                ErrorCode::Conflict,
                "intent changed concurrently; read its current state",
            ));
        }
        Ok(())
    }

    /// Load one configuration record (`kind` is `vault`, `wallet`,
    /// `destination`, `proposal`, or `webhook`). Returns `Ok(None)` when absent,
    /// `RecoveryRequired` when the stored JSON no longer decodes, and
    /// `AuthorityUnavailable` on a database error.
    pub(crate) fn record<T: serde::de::DeserializeOwned>(&self, kind: &str, id: &str) -> OicResult<Option<T>> {
        let body: Option<String> = self
            .db
            .lock()
            .query_row("SELECT body FROM api_records WHERE kind=?1 AND id=?2", params![kind, self.row(kind, id)], |row| row.get(0))
            .optional()
            .map_err(storage)?;
        body.map(|b| serde_json::from_str(&self.decode_for(id, b)?).map_err(|_| OicError::new(ErrorCode::RecoveryRequired, format!("API {kind} record is corrupt"))))
            .transpose()
    }

    /// Every record of `kind`, ordered by id (a sealed store sorts the ids
    /// it decrypts, since its row keys are tags). Errors as for
    /// [`Self::record`].
    pub(crate) fn records<T: serde::de::DeserializeOwned>(&self, kind: &str) -> OicResult<Vec<T>> {
        let db = self.db.lock();
        let mut stmt = db.prepare("SELECT id, body FROM api_records WHERE kind=?1").map_err(storage)?;
        let rows = stmt.query_map([kind], |row| Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?))).map_err(storage)?;
        let mut bodies = rows
            .map(|r| {
                let (row_id, stored) = r.map_err(storage)?;
                let (id, body) = self.decode_row(stored)?;
                Ok((id.unwrap_or(row_id), body))
            })
            .collect::<OicResult<Vec<_>>>()?;
        bodies.sort_by(|a, b| a.0.cmp(&b.0));
        bodies
            .into_iter()
            .map(|(_, body)| serde_json::from_str(&body).map_err(|_| OicError::new(ErrorCode::RecoveryRequired, format!("API {kind} record is corrupt"))))
            .collect()
    }

    /// Insert a record unless one already exists under `(kind, id)`, and
    /// return what is stored afterwards, so a caller can compare it with what
    /// it tried to write (equal: idempotent repeat; different: conflict).
    pub(crate) fn insert_record<T: serde::Serialize + serde::de::DeserializeOwned>(&self, kind: &str, id: &str, value: &T) -> OicResult<T> {
        let body = self.encode(id, serde_json::to_string(value).map_err(storage)?)?;
        self.db
            .lock()
            .execute("INSERT INTO api_records (kind,id,body) VALUES (?1,?2,?3) ON CONFLICT(kind,id) DO NOTHING", params![kind, self.row(kind, id), body])
            .map_err(storage)?;
        self.record(kind, id)?.ok_or_else(|| OicError::internal("inserted API record vanished"))
    }

    /// Write a record whether or not one exists under `(kind, id)`. Only for
    /// derived status the API owns alone (webhook delivery health), never
    /// for configuration, which goes through [`Self::replace_record`].
    pub(crate) fn put_record<T: serde::Serialize>(&self, kind: &str, id: &str, value: &T) -> OicResult<()> {
        let body = self.encode(id, serde_json::to_string(value).map_err(storage)?)?;
        self.db
            .lock()
            .execute("INSERT INTO api_records (kind,id,body) VALUES (?1,?2,?3) ON CONFLICT(kind,id) DO UPDATE SET body=excluded.body", params![kind, self.row(kind, id), body])
            .map_err(storage)?;
        Ok(())
    }

    /// Compare-and-swap one record from `old` to `new`. Returns `Conflict`
    /// when the stored body is no longer `old`, so two API processes cannot
    /// both apply one configuration step.
    pub(crate) fn replace_record<T: serde::Serialize>(&self, kind: &str, id: &str, old: &T, new: &T) -> OicResult<()> {
        let old_body = serde_json::to_string(old).map_err(storage)?;
        let new_body = serde_json::to_string(new).map_err(storage)?;
        let mut db = self.db.lock();
        let tx = db.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate).map_err(storage)?;
        let swapped = self.swap(&tx, "api_records", "kind=?1 AND id=?2", &[&kind, &self.row(kind, id)], id, &old_body, &new_body)?;
        tx.commit().map_err(storage)?;
        if !swapped {
            return Err(OicError::new(ErrorCode::Conflict, format!("{kind} {id} changed concurrently; read its current state")));
        }
        Ok(())
    }

    /// In one SQLite transaction: compare-and-swap both `a = (kind, id, old,
    /// new)` and `b`, and replace every other record of `a`'s kind for which
    /// `update_others` returns a new value, provided every guard holds.
    /// Returns `Conflict` and writes nothing when either stored body is no
    /// longer its `old` or a guard fails.
    pub(crate) fn replace_two<A: serde::Serialize + serde::de::DeserializeOwned, B: serde::Serialize>(
        &self,
        a: (&str, &str, &A, &A),
        b: (&str, &str, &B, &B),
        guards: &[Guard],
        update_others: impl Fn(A) -> Option<A>,
    ) -> OicResult<()> {
        let (a_old, a_new) = (serde_json::to_string(a.2).map_err(storage)?, serde_json::to_string(a.3).map_err(storage)?);
        let (b_old, b_new) = (serde_json::to_string(b.2).map_err(storage)?, serde_json::to_string(b.3).map_err(storage)?);
        let mut db = self.db.lock();
        let tx = db.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate).map_err(storage)?;
        self.check_guards(&tx, guards)?;
        self.update_others_in(&tx, a.0, a.1, update_others)?;
        for (kind, id, old, new) in [(a.0, a.1, &a_old, &a_new), (b.0, b.1, &b_old, &b_new)] {
            if !self.swap(&tx, "api_records", "kind=?1 AND id=?2", &[&kind, &self.row(kind, id)], id, old, new)? {
                return Err(OicError::new(ErrorCode::Conflict, format!("{kind} {id} changed concurrently; read its current state")));
            }
        }
        tx.commit().map_err(storage)
    }

    /// In one SQLite transaction: compare-and-swap `(kind, id)` from `old` to
    /// `new`, and replace every other record of `kind` for which `update`
    /// returns a new value, provided every guard holds. The transaction
    /// holds the write lock from its start, so `update` sees what concurrent
    /// writers committed. Returns `Conflict` and writes nothing when the swap
    /// or a guard fails.
    pub(crate) fn replace_record_and_update_others<T: serde::Serialize + serde::de::DeserializeOwned>(
        &self,
        (kind, id, old, new): (&str, &str, &T, &T),
        guards: &[Guard],
        update: impl Fn(T) -> Option<T>,
    ) -> OicResult<()> {
        let old_body = serde_json::to_string(old).map_err(storage)?;
        let new_body = serde_json::to_string(new).map_err(storage)?;
        let mut db = self.db.lock();
        let tx = db.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate).map_err(storage)?;
        self.check_guards(&tx, guards)?;
        self.update_others_in(&tx, kind, id, update)?;
        if !self.swap(&tx, "api_records", "kind=?1 AND id=?2", &[&kind, &self.row(kind, id)], id, &old_body, &new_body)? {
            return Err(OicError::new(ErrorCode::Conflict, format!("{kind} {id} changed concurrently; read its current state")));
        }
        tx.commit().map_err(storage)
    }

    /// In one SQLite transaction: compare-and-swap `swap = (kind, id, old,
    /// new)` and insert `insert = (kind, id, value)`, which must not exist
    /// yet, provided every guard holds. Returns `Conflict` and writes nothing
    /// when any check fails, so two records that only make sense together
    /// are never split by a concurrent writer or a crash.
    pub(crate) fn replace_and_insert<A: serde::Serialize, B: serde::Serialize>(&self, swap: (&str, &str, &A, &A), insert: (&str, &str, &B), guards: &[Guard]) -> OicResult<()> {
        let ((kind, id, old, new), (insert_kind, insert_id, value)) = (swap, insert);
        let old_body = serde_json::to_string(old).map_err(storage)?;
        let new_body = serde_json::to_string(new).map_err(storage)?;
        let insert_body = self.encode(insert_id, serde_json::to_string(value).map_err(storage)?)?;
        let mut db = self.db.lock();
        let tx = db.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate).map_err(storage)?;
        self.check_guards(&tx, guards)?;
        let swapped = self.swap(&tx, "api_records", "kind=?1 AND id=?2", &[&kind, &self.row(kind, id)], id, &old_body, &new_body)?;
        let inserted = tx
            .execute("INSERT INTO api_records (kind,id,body) VALUES (?1,?2,?3) ON CONFLICT(kind,id) DO NOTHING", params![insert_kind, self.row(insert_kind, insert_id), insert_body])
            .map_err(storage)?;
        if !swapped || inserted != 1 {
            return Err(OicError::new(ErrorCode::Conflict, format!("{kind} {id} or {insert_kind} {insert_id} changed concurrently; read their current state")));
        }
        tx.commit().map_err(storage)
    }

    /// Record that `credential` also covers `vault` (see `Api::provision_vault`).
    pub(crate) fn grant_vault(&self, credential: &CredentialId, vault: &VaultId) -> OicResult<()> {
        self.db
            .lock()
            .execute("INSERT INTO api_vault_grants (credential,vault) VALUES (?1,?2) ON CONFLICT DO NOTHING", params![credential.as_str(), vault.as_str()])
            .map_err(storage)?;
        Ok(())
    }

    /// Whether `credential` was granted `vault` by `grant_vault`.
    pub(crate) fn has_vault_grant(&self, credential: &CredentialId, vault: &VaultId) -> OicResult<bool> {
        self.db
            .lock()
            .query_row("SELECT 1 FROM api_vault_grants WHERE credential=?1 AND vault=?2", params![credential.as_str(), vault.as_str()], |_| Ok(()))
            .optional()
            .map(|r| r.is_some())
            .map_err(storage)
    }
}

/// Bodies in either table whose stored form is (`LIKE`) or is not
/// (`NOT LIKE`) sealed.
fn count(db: &Connection, op: &str) -> OicResult<i64> {
    let mut total = 0;
    for table in ["api_intents", "api_records"] {
        let n: i64 = db
            .query_row(&format!("SELECT count(*) FROM {table} WHERE body {op} ?1"), [SEALED_LIKE], |r| r.get(0))
            .map_err(storage)?;
        total += n;
    }
    Ok(total)
}

/// The row key of `(kind, id)` in a sealed store: hex of
/// `HMAC-SHA256(index, kind || 0 || id)`.
fn tag(index: &[u8; 32], kind: &str, id: &str) -> String {
    use hmac::{Mac, SimpleHmac};
    let mut mac = <SimpleHmac<sha2::Sha256> as Mac>::new_from_slice(index).expect("HMAC takes any key length");
    mac.update(kind.as_bytes());
    mac.update(&[0]);
    mac.update(id.as_bytes());
    hex::encode(mac.finalize().into_bytes())
}

/// A sealed row body: `[id, body]` as JSON, sealed as one hex line.
fn seal_body(key: &oic_at_rest::AtRestKey, id: &str, body: &str) -> OicResult<String> {
    let plain = serde_json::to_vec(&(id, body)).map_err(storage)?;
    Ok(String::from_utf8(oic_at_rest::seal_line(key, SEALED_BODY_PURPOSE, &plain)?).expect("hex is UTF-8"))
}

/// The id and body of a row sealed by [`seal_body`].
fn open_body(key: &oic_at_rest::AtRestKey, stored: &str) -> OicResult<(String, String)> {
    let plain = zeroize::Zeroizing::new(oic_at_rest::open_line(key, SEALED_BODY_PURPOSE, stored.as_bytes())?);
    serde_json::from_slice(&plain).map_err(|_| OicError::new(ErrorCode::RecoveryRequired, "sealed API record is corrupt"))
}

/// The store's row-tag key, opened under `key`. When `api_index` is empty
/// and `create` is set, a random one is sealed and stored first; otherwise
/// a missing one is `RecoveryRequired`. A key that does not open it is
/// `RecoveryRequired` (another installation's key).
fn index_key(db: &Connection, key: &oic_at_rest::AtRestKey, create: bool) -> OicResult<zeroize::Zeroizing<[u8; 32]>> {
    use rand::RngCore;
    let read = |db: &Connection| -> OicResult<Option<String>> {
        db.query_row("SELECT sealed FROM api_index WHERE singleton=1", [], |r| r.get(0)).optional().map_err(storage)
    };
    let stored = match read(db)? {
        Some(stored) => stored,
        None if create => {
            let mut fresh = zeroize::Zeroizing::new([0u8; 32]);
            rand::rngs::OsRng.fill_bytes(fresh.as_mut());
            let sealed = String::from_utf8(oic_at_rest::seal_line(key, INDEX_PURPOSE, fresh.as_ref())?).expect("hex is UTF-8");
            db.execute("INSERT INTO api_index VALUES (1,?1) ON CONFLICT(singleton) DO NOTHING", [sealed]).map_err(storage)?;
            read(db)?.ok_or_else(|| storage("api_index row vanished"))?
        }
        None => return Err(OicError::new(ErrorCode::RecoveryRequired, "API database holds sealed records but no row-tag key")),
    };
    let plain = zeroize::Zeroizing::new(oic_at_rest::open_line(key, INDEX_PURPOSE, stored.as_bytes())?);
    let bytes: [u8; 32] = plain.as_slice().try_into().map_err(|_| OicError::new(ErrorCode::RecoveryRequired, "API row-tag key is not 32 bytes"))?;
    Ok(zeroize::Zeroizing::new(bytes))
}

/// Checkpoint and truncate the WAL of the database at `path`, and confirm
/// it is empty: a checkpoint blocked by another reader returns busy rather
/// than an error and leaves earlier frames (old plaintext) in the WAL.
fn truncate_wal(db: &Connection, path: &Path) -> OicResult<()> {
    let busy: i64 = db.query_row("PRAGMA wal_checkpoint(TRUNCATE)", [], |r| r.get(0)).map_err(storage)?;
    let mut wal = path.as_os_str().to_owned();
    wal.push("-wal");
    let left = match std::fs::metadata(&wal) {
        Ok(m) => m.len(),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => 0,
        Err(e) => return Err(storage(e)),
    };
    if busy != 0 || left != 0 {
        return Err(storage("another connection holds api.sqlite open, so its WAL could not be truncated; stop it and run the migration again"));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sealed(path: &Path) -> ApiStore {
        ApiStore::open_sealed(path, InstitutionId::unchecked("inst"), EnvironmentId::unchecked("env"), oic_at_rest::AtRestKey::from_bytes([3; 32])).unwrap()
    }

    /// CodeRabbit review on PR #112: a sealed body copied into another
    /// record's row (by a writer without the key) is refused on read, never
    /// returned as that record; and a sealed database whose row is no longer
    /// a sealed record is refused by the migration instead of re-filed.
    #[test]
    fn sealed_rows_are_bound_to_their_record_and_the_migration_refuses_a_damaged_one() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("api.sqlite");
        let store = sealed(&path);
        store.insert_record("vault", "a", &"alpha".to_string()).unwrap();
        store.insert_record("vault", "b", &"beta".to_string()).unwrap();
        let body = |id: &str| -> String {
            store.db.lock().query_row("SELECT body FROM api_records WHERE kind='vault' AND id=?1", [store.row("vault", id)], |r| r.get(0)).unwrap()
        };
        let (a, b) = (body("a"), body("b"));
        store.db.lock().execute("UPDATE api_records SET body=?1 WHERE id=?2", params![b, store.row("vault", "a")]).unwrap();
        assert_eq!(store.record::<String>("vault", "a").unwrap_err().code, ErrorCode::RecoveryRequired);
        assert_eq!(store.replace_record("vault", "a", &"beta".to_string(), &"gamma".to_string()).unwrap_err().code, ErrorCode::RecoveryRequired);
        assert_eq!(store.record::<String>("vault", "b").unwrap(), Some("beta".to_string()));

        // A body that lost its sealed-record prefix.
        store.db.lock().execute("UPDATE api_records SET body=?1 WHERE id=?2", params![&a[2..], store.row("vault", "a")]).unwrap();
        drop(store);
        let refused = ApiStore::seal_in_place(&path, &oic_at_rest::AtRestKey::from_bytes([3; 32])).unwrap_err();
        assert_eq!(refused.code, ErrorCode::RecoveryRequired, "{}", refused.detail);
    }
}
