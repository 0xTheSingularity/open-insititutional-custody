use crate::IntentRecord;
use oic_domain_types::*;
use parking_lot::Mutex;
use rusqlite::{Connection, OptionalExtension, params};
use std::path::Path;

/// Public operation material only. The authority and signer ledgers remain
/// separate stores with their own fencing and issuance contracts.
pub struct ApiStore {
    db: Mutex<Connection>,
    institution: InstitutionId,
    environment: EnvironmentId,
}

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

/// `Conflict` unless every guard holds.
fn check_guards(tx: &rusqlite::Transaction<'_>, guards: &[Guard]) -> OicResult<()> {
    let conflict = |kind: &str, what: &str| OicError::new(ErrorCode::Conflict, format!("{kind} {what} changed concurrently; read its current state"));
    for g in guards {
        match g {
            Guard::Record { kind, id, body } => {
                let held: Option<String> =
                    tx.query_row("SELECT body FROM api_records WHERE kind=?1 AND id=?2", params![kind, id], |row| row.get(0)).optional().map_err(storage)?;
                if held != *body {
                    return Err(conflict(kind, id));
                }
            }
            Guard::Matching { kind, matches, bodies } => {
                let mut stmt = tx.prepare("SELECT id, body FROM api_records WHERE kind=?1 ORDER BY id").map_err(storage)?;
                let rows = stmt.query_map(params![kind], |row| Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?))).map_err(storage)?;
                let mut held = Vec::new();
                for row in rows {
                    let (id, body) = row.map_err(storage)?;
                    if matches(&body) {
                        held.push((id, body));
                    }
                }
                if held != *bodies {
                    return Err(conflict(kind, "records"));
                }
            }
        }
    }
    Ok(())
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
        let db = Connection::open(path).map_err(storage)?;
        db.busy_timeout(std::time::Duration::from_secs(5))
            .map_err(storage)?;
        db.execute_batch("PRAGMA journal_mode=WAL; PRAGMA synchronous=FULL;
            CREATE TABLE IF NOT EXISTS api_scope (singleton INTEGER PRIMARY KEY CHECK(singleton=1), institution TEXT NOT NULL, environment TEXT NOT NULL);
            CREATE TABLE IF NOT EXISTS api_intents (id TEXT PRIMARY KEY, body TEXT NOT NULL);
            CREATE TABLE IF NOT EXISTS api_records (kind TEXT NOT NULL, id TEXT NOT NULL, body TEXT NOT NULL, PRIMARY KEY (kind, id));
            CREATE TABLE IF NOT EXISTS api_vault_grants (credential TEXT NOT NULL, vault TEXT NOT NULL, PRIMARY KEY (credential, vault));")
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
        Ok(Self {
            db: Mutex::new(db),
            institution,
            environment,
        })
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
                [id.as_str()],
                |row| row.get(0),
            )
            .optional()
            .map_err(storage)?;
        serde_json::from_str(&body.ok_or_else(|| OicError::new(ErrorCode::NotFound, "intent"))?)
            .map_err(|_| OicError::new(ErrorCode::RecoveryRequired, "API intent record is corrupt"))
    }

    /// Insert an intent record or return the existing record for the same intent.
    /// Existing candidate and dispatch state are preserved. A different intent
    /// body under the same ID returns `Conflict`; serialization, database, and
    /// record-read errors propagate.
    pub(crate) fn insert(&self, record: &IntentRecord) -> OicResult<IntentRecord> {
        let body = serde_json::to_string(record).map_err(storage)?;
        self.db
            .lock()
            .execute(
                "INSERT INTO api_intents (id,body) VALUES (?1,?2) ON CONFLICT(id) DO NOTHING",
                params![record.intent.intent_id.as_str(), body],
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
        let count = self
            .db
            .lock()
            .execute(
                "UPDATE api_intents SET body=?1 WHERE id=?2 AND body=?3",
                params![new_body, old.intent.intent_id.as_str(), old_body],
            )
            .map_err(storage)?;
        if count != 1 {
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
            .query_row("SELECT body FROM api_records WHERE kind=?1 AND id=?2", params![kind, id], |row| row.get(0))
            .optional()
            .map_err(storage)?;
        body.map(|b| serde_json::from_str(&b).map_err(|_| OicError::new(ErrorCode::RecoveryRequired, format!("API {kind} record is corrupt"))))
            .transpose()
    }

    /// Every record of `kind`, ordered by id. Errors as for [`Self::record`].
    pub(crate) fn records<T: serde::de::DeserializeOwned>(&self, kind: &str) -> OicResult<Vec<T>> {
        let db = self.db.lock();
        let mut stmt = db.prepare("SELECT body FROM api_records WHERE kind=?1 ORDER BY id").map_err(storage)?;
        let rows = stmt.query_map([kind], |row| row.get::<_, String>(0)).map_err(storage)?;
        rows.map(|r| {
            let body = r.map_err(storage)?;
            serde_json::from_str(&body).map_err(|_| OicError::new(ErrorCode::RecoveryRequired, format!("API {kind} record is corrupt")))
        })
        .collect()
    }

    /// Insert a record unless one already exists under `(kind, id)`, and
    /// return what is stored afterwards, so a caller can compare it with what
    /// it tried to write (equal: idempotent repeat; different: conflict).
    pub(crate) fn insert_record<T: serde::Serialize + serde::de::DeserializeOwned>(&self, kind: &str, id: &str, value: &T) -> OicResult<T> {
        let body = serde_json::to_string(value).map_err(storage)?;
        self.db
            .lock()
            .execute("INSERT INTO api_records (kind,id,body) VALUES (?1,?2,?3) ON CONFLICT(kind,id) DO NOTHING", params![kind, id, body])
            .map_err(storage)?;
        self.record(kind, id)?.ok_or_else(|| OicError::internal("inserted API record vanished"))
    }

    /// Write a record whether or not one exists under `(kind, id)`. Only for
    /// derived status the API owns alone (webhook delivery health), never
    /// for configuration, which goes through [`Self::replace_record`].
    pub(crate) fn put_record<T: serde::Serialize>(&self, kind: &str, id: &str, value: &T) -> OicResult<()> {
        let body = serde_json::to_string(value).map_err(storage)?;
        self.db
            .lock()
            .execute("INSERT INTO api_records (kind,id,body) VALUES (?1,?2,?3) ON CONFLICT(kind,id) DO UPDATE SET body=excluded.body", params![kind, id, body])
            .map_err(storage)?;
        Ok(())
    }

    /// Compare-and-swap one record from `old` to `new`. Returns `Conflict`
    /// when the stored body is no longer `old`, so two API processes cannot
    /// both apply one configuration step.
    pub(crate) fn replace_record<T: serde::Serialize>(&self, kind: &str, id: &str, old: &T, new: &T) -> OicResult<()> {
        let old_body = serde_json::to_string(old).map_err(storage)?;
        let new_body = serde_json::to_string(new).map_err(storage)?;
        let count = self
            .db
            .lock()
            .execute("UPDATE api_records SET body=?1 WHERE kind=?2 AND id=?3 AND body=?4", params![new_body, kind, id, old_body])
            .map_err(storage)?;
        if count != 1 {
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
        check_guards(&tx, guards)?;
        let others: Vec<(String, String)> = {
            let mut stmt = tx.prepare("SELECT id, body FROM api_records WHERE kind=?1 AND id<>?2").map_err(storage)?;
            let rows = stmt.query_map(params![a.0, a.1], |row| Ok((row.get(0)?, row.get(1)?))).map_err(storage)?;
            rows.collect::<Result<_, _>>().map_err(storage)?
        };
        for (other_id, body) in others {
            let value: A = serde_json::from_str(&body).map_err(|_| OicError::new(ErrorCode::RecoveryRequired, format!("API {} record is corrupt", a.0)))?;
            if let Some(updated) = update_others(value) {
                let updated = serde_json::to_string(&updated).map_err(storage)?;
                tx.execute("UPDATE api_records SET body=?1 WHERE kind=?2 AND id=?3", params![updated, a.0, other_id]).map_err(storage)?;
            }
        }
        for (kind, id, old, new) in [(a.0, a.1, &a_old, &a_new), (b.0, b.1, &b_old, &b_new)] {
            if tx.execute("UPDATE api_records SET body=?1 WHERE kind=?2 AND id=?3 AND body=?4", params![new, kind, id, old]).map_err(storage)? != 1 {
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
        check_guards(&tx, guards)?;
        let others: Vec<(String, String)> = {
            let mut stmt = tx.prepare("SELECT id, body FROM api_records WHERE kind=?1 AND id<>?2").map_err(storage)?;
            let rows = stmt.query_map(params![kind, id], |row| Ok((row.get(0)?, row.get(1)?))).map_err(storage)?;
            rows.collect::<Result<_, _>>().map_err(storage)?
        };
        for (other_id, body) in others {
            let value: T = serde_json::from_str(&body).map_err(|_| OicError::new(ErrorCode::RecoveryRequired, format!("API {kind} record is corrupt")))?;
            if let Some(updated) = update(value) {
                let updated = serde_json::to_string(&updated).map_err(storage)?;
                tx.execute("UPDATE api_records SET body=?1 WHERE kind=?2 AND id=?3", params![updated, kind, other_id]).map_err(storage)?;
            }
        }
        if tx.execute("UPDATE api_records SET body=?1 WHERE kind=?2 AND id=?3 AND body=?4", params![new_body, kind, id, old_body]).map_err(storage)? != 1 {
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
        let insert_body = serde_json::to_string(value).map_err(storage)?;
        let mut db = self.db.lock();
        let tx = db.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate).map_err(storage)?;
        check_guards(&tx, guards)?;
        let swapped = tx.execute("UPDATE api_records SET body=?1 WHERE kind=?2 AND id=?3 AND body=?4", params![new_body, kind, id, old_body]).map_err(storage)?;
        let inserted = tx
            .execute("INSERT INTO api_records (kind,id,body) VALUES (?1,?2,?3) ON CONFLICT(kind,id) DO NOTHING", params![insert_kind, insert_id, insert_body])
            .map_err(storage)?;
        if swapped != 1 || inserted != 1 {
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
