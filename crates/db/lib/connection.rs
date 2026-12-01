//! Typed wrappers around `sea_orm::DatabaseConnection`.
//!
//! Splits a connection into [`DbReadConnection`] and [`DbWriteConnection`]
//! so the type system enforces which pool a given operation hits. SQLite is
//! single-writer system-wide; routing every write through a dedicated
//! single-connection write pool turns intra-process contention into an
//! in-process queue rather than `SQLITE_BUSY` retries.
//!
//! Both types implement [`sea_orm::ConnectionTrait`], so existing query
//! builders (`Entity::find().all(db)`, `Entity::insert(...).exec(db)`, etc.)
//! work without source changes — callers just pick the right type for the
//! operation.

use std::{future::Future, path::Path, time::Duration};

use sea_orm::{
    ConnectionTrait, DatabaseConnection, DatabaseTransaction, DbBackend, DbErr, ExecResult,
    QueryResult, SqliteTransactionMode, Statement, TransactionOptions, TransactionTrait,
};

use crate::{pool, retry, retry::IsSqliteBusy};

/// Read pool. Multi-connection; concurrent reads enabled by WAL mode.
///
/// `ConnectionTrait` is implemented so SELECTs work transparently. Writes
/// also technically execute (sea-orm has no read-only enforcement at the
/// trait level), but doing so via this type defeats the purpose — write
/// paths must take a [`DbWriteConnection`] argument.
///
/// `Clone` is cheap: the inner `DatabaseConnection` holds an `Arc` over
/// the underlying sqlx pool, so clones share connection state.
#[derive(Debug, Clone)]
pub struct DbReadConnection(DatabaseConnection);

/// Write pool. Single connection; serialises in-process writes so the
/// SQLite writer lock is never contested from within one process.
///
/// Cross-process contention with other writers (e.g. the in-VM runtime)
/// still exists and is absorbed by the `busy_timeout` PRAGMA + the
/// retry-on-busy transaction helpers (added in a follow-up step).
///
/// `Clone` is cheap: the inner `DatabaseConnection` holds an `Arc` over
/// the underlying sqlx pool, so clones share the same single connection.
#[derive(Debug, Clone)]
pub struct DbWriteConnection(DatabaseConnection);

impl DbReadConnection {
    /// Wrap a sea-orm connection as a read pool.
    pub fn new(inner: DatabaseConnection) -> Self {
        Self(inner)
    }

    /// Open a stand-alone read pool at `db_path` with shared PRAGMAs.
    ///
    /// Read-only: opening a non-existent DB fails rather than creating it, so a
    /// read consumer never authors or pre-empts the catalog owned by `msb`.
    pub async fn open(
        db_path: &Path,
        max_connections: u32,
        connect_timeout: Duration,
        busy_timeout: Duration,
    ) -> Result<Self, sqlx::Error> {
        let conn = pool::build_pool(
            db_path,
            max_connections,
            connect_timeout,
            busy_timeout,
            false,
        )
        .await?;
        Ok(Self(conn))
    }

    /// Open an existing catalog without creating it or changing its journal mode.
    ///
    /// Intended for short control lookups after the caller coordinates with migrations.
    /// This is a normal WAL-aware reader, never an immutable-file shortcut.
    pub async fn open_read_only(
        db_path: &Path,
        connect_timeout: Duration,
        busy_timeout: Duration,
    ) -> Result<Self, sqlx::Error> {
        // Read-only callers can be the first process to inspect an existing catalog (for
        // example, storage-usage queries), so tighten legacy files before opening SQLite.
        let db_path = crate::private_storage::prepare_database_file(db_path, false)
            .map_err(sqlx::Error::Io)?;
        let options = sqlx::sqlite::SqliteConnectOptions::new()
            .filename(&db_path)
            .read_only(true)
            .create_if_missing(false)
            .busy_timeout(busy_timeout);
        let pool = sqlx::sqlite::SqlitePoolOptions::new()
            .max_connections(1)
            .acquire_timeout(connect_timeout)
            .connect_with(options)
            .await?;
        Ok(Self(sea_orm::SqlxSqliteConnector::from_sqlx_sqlite_pool(
            pool,
        )))
    }

    /// Borrow the underlying sea-orm connection.
    pub fn inner(&self) -> &DatabaseConnection {
        &self.0
    }
}

impl DbWriteConnection {
    /// Wrap a sea-orm connection as a write pool.
    pub fn new(inner: DatabaseConnection) -> Self {
        Self(inner)
    }

    /// Open a stand-alone single-connection write pool at `db_path`.
    ///
    /// Used by callers that don't need a paired read pool (e.g. the in-VM
    /// runtime, which only writes run records).
    pub async fn open(
        db_path: &Path,
        connect_timeout: Duration,
        busy_timeout: Duration,
    ) -> Result<Self, sqlx::Error> {
        let conn = pool::build_pool(db_path, 1, connect_timeout, busy_timeout, true).await?;
        Ok(Self(conn))
    }

    /// Borrow the underlying sea-orm connection.
    pub fn inner(&self) -> &DatabaseConnection {
        &self.0
    }

    /// Run a multi-statement atomic write inside a transaction with
    /// automatic retry on `SQLITE_BUSY` / `SQLITE_BUSY_SNAPSHOT`. Use this
    /// when you need several writes to commit (or roll back) as a unit.
    /// Single-statement writes don't need this — auto-commit `.exec(db)`
    /// already retries via the `ConnectionTrait` impl below.
    ///
    /// The transaction is deferred, so it only takes the write lock if it
    /// issues a write. Use [`Self::transaction_immediate`] for short catalog
    /// operations that read first and need to write under contention.
    ///
    /// `f` is invoked once per attempt with a freshly opened transaction.
    /// Return `Ok((txn, value))` to commit, or any `Err` to roll back (the
    /// helper drops the transaction on failure, which sea-orm rolls back).
    /// The closure must be callable multiple times: clone owned data inside
    /// the body so retries see fresh values.
    ///
    /// Generic over the closure's error type `E` so callers can return
    /// app-level errors directly (e.g. `MicrosandboxError`) provided
    /// `E: From<DbErr> + IsSqliteBusy`.
    pub async fn transaction<F, Fut, T, E>(&self, f: F) -> Result<T, E>
    where
        F: Fn(DatabaseTransaction) -> Fut,
        Fut: Future<Output = Result<(DatabaseTransaction, T), E>> + Send,
        T: Send,
        E: From<DbErr> + IsSqliteBusy,
    {
        self.transaction_with_options(TransactionOptions::default(), f)
            .await
    }

    /// Run an atomic write transaction that takes SQLite's write lock before
    /// invoking `f`. SQLite honors `busy_timeout` when acquiring the lock at
    /// `BEGIN IMMEDIATE`, while upgrading a stale read transaction fails
    /// immediately. Keep filesystem and other external work outside this
    /// transaction because it blocks all other catalog writers.
    ///
    /// The closure and retry contract is the same as [`Self::transaction`].
    pub async fn transaction_immediate<F, Fut, T, E>(&self, f: F) -> Result<T, E>
    where
        F: Fn(DatabaseTransaction) -> Fut,
        Fut: Future<Output = Result<(DatabaseTransaction, T), E>> + Send,
        T: Send,
        E: From<DbErr> + IsSqliteBusy,
    {
        let options = TransactionOptions {
            sqlite_transaction_mode: Some(SqliteTransactionMode::Immediate),
            ..Default::default()
        };
        self.transaction_with_options(options, f).await
    }

    async fn transaction_with_options<F, Fut, T, E>(
        &self,
        options: TransactionOptions,
        f: F,
    ) -> Result<T, E>
    where
        F: Fn(DatabaseTransaction) -> Fut,
        Fut: Future<Output = Result<(DatabaseTransaction, T), E>> + Send,
        T: Send,
        E: From<DbErr> + IsSqliteBusy,
    {
        retry::retry_on_busy(|| async {
            let txn = self.0.begin_with_options(options).await?;
            let (txn, value) = f(txn).await?;
            txn.commit().await?;
            Ok(value)
        })
        .await
    }
}

#[async_trait::async_trait]
impl ConnectionTrait for DbReadConnection {
    fn get_database_backend(&self) -> DbBackend {
        self.0.get_database_backend()
    }

    async fn execute_raw(&self, stmt: Statement) -> Result<ExecResult, DbErr> {
        self.0.execute_raw(stmt).await
    }

    async fn execute_unprepared(&self, sql: &str) -> Result<ExecResult, DbErr> {
        self.0.execute_unprepared(sql).await
    }

    async fn query_one_raw(&self, stmt: Statement) -> Result<Option<QueryResult>, DbErr> {
        self.0.query_one_raw(stmt).await
    }

    async fn query_all_raw(&self, stmt: Statement) -> Result<Vec<QueryResult>, DbErr> {
        self.0.query_all_raw(stmt).await
    }

    fn support_returning(&self) -> bool {
        self.0.support_returning()
    }

    fn is_mock_connection(&self) -> bool {
        self.0.is_mock_connection()
    }
}

// Auto-retry every auto-commit operation on the writer pool. Sea-orm
// callers (`Entity::insert(...).exec(db)` etc.) ultimately funnel through
// these required `*_raw` methods — the provided builder-taking methods
// (`execute`, `query_one`, `query_all`) build the statement and delegate
// here — so wrapping them in `retry_on_busy` gives every single-statement
// write inter-process retry semantics without per-call-site code.
//
// `Statement` is `Clone`, so the closure can produce a fresh future on
// each retry. Multi-statement atomic work still uses `transaction()`
// above (which retries the whole closure body); statements *inside* a
// transaction call `ConnectionTrait` methods on `DatabaseTransaction`,
// not on this type, so no double-retry occurs.
#[async_trait::async_trait]
impl ConnectionTrait for DbWriteConnection {
    fn get_database_backend(&self) -> DbBackend {
        self.0.get_database_backend()
    }

    async fn execute_raw(&self, stmt: Statement) -> Result<ExecResult, DbErr> {
        retry::retry_on_busy(|| async { self.0.execute_raw(stmt.clone()).await }).await
    }

    async fn execute_unprepared(&self, sql: &str) -> Result<ExecResult, DbErr> {
        retry::retry_on_busy(|| async { self.0.execute_unprepared(sql).await }).await
    }

    async fn query_one_raw(&self, stmt: Statement) -> Result<Option<QueryResult>, DbErr> {
        retry::retry_on_busy(|| async { self.0.query_one_raw(stmt.clone()).await }).await
    }

    async fn query_all_raw(&self, stmt: Statement) -> Result<Vec<QueryResult>, DbErr> {
        retry::retry_on_busy(|| async { self.0.query_all_raw(stmt.clone()).await }).await
    }

    fn support_returning(&self) -> bool {
        self.0.support_returning()
    }

    fn is_mock_connection(&self) -> bool {
        self.0.is_mock_connection()
    }
}

//--------------------------------------------------------------------------------------------------
// Tests
//--------------------------------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use std::sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    };

    use super::*;

    const TIMEOUT: Duration = Duration::from_secs(5);

    #[tokio::test]
    async fn strict_reader_sees_wal_commits_but_cannot_write() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("catalog.db");
        let writer = DbWriteConnection::open(&path, TIMEOUT, TIMEOUT)
            .await
            .unwrap();
        writer
            .execute_unprepared("CREATE TABLE control_test (value INTEGER)")
            .await
            .unwrap();
        let reader = DbReadConnection::open_read_only(&path, TIMEOUT, TIMEOUT)
            .await
            .unwrap();
        // Keep the writer alive: control reads must see WAL commits, not an immutable
        // view of only the main database file.
        writer
            .execute_unprepared("INSERT INTO control_test VALUES (42)")
            .await
            .unwrap();
        let row = reader
            .query_one_raw(Statement::from_string(
                DbBackend::Sqlite,
                "SELECT value FROM control_test",
            ))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(row.try_get_by_index::<i64>(0).unwrap(), 42);
        assert!(
            reader
                .execute_unprepared("INSERT INTO control_test VALUES (43)")
                .await
                .is_err()
        );
    }

    #[tokio::test]
    async fn strict_reader_never_creates_a_catalog() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("missing.db");
        assert!(
            DbReadConnection::open_read_only(&path, TIMEOUT, TIMEOUT)
                .await
                .is_err()
        );
        assert!(!path.exists());
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn strict_reader_tightens_legacy_catalog_permissions() {
        use std::os::unix::fs::PermissionsExt;

        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("catalog.db");
        let writer = DbWriteConnection::open(&path, TIMEOUT, TIMEOUT)
            .await
            .unwrap();
        writer
            .execute_unprepared("CREATE TABLE permission_test (value INTEGER)")
            .await
            .unwrap();
        drop(writer);

        let wal_path = path.with_file_name("catalog.db-wal");
        let shm_path = path.with_file_name("catalog.db-shm");
        std::fs::write(&wal_path, b"legacy wal").unwrap();
        std::fs::write(&shm_path, b"legacy shm").unwrap();
        for candidate in [&path, &wal_path, &shm_path] {
            std::fs::set_permissions(candidate, std::fs::Permissions::from_mode(0o644)).unwrap();
        }

        let reader = DbReadConnection::open_read_only(&path, TIMEOUT, TIMEOUT)
            .await
            .unwrap();
        drop(reader);

        for candidate in [&path, &wal_path, &shm_path] {
            if !candidate.exists() {
                continue;
            }
            assert_eq!(
                std::fs::metadata(candidate).unwrap().permissions().mode() & 0o777,
                crate::pool::PRIVATE_DATABASE_FILE_MODE
            );
        }
    }

    #[tokio::test]
    async fn read_open_does_not_create_db() {
        // Existing directory, missing DB file.
        let dir = tempfile::tempdir().unwrap();
        let db_path = dir.path().join("catalog.db");

        let result = DbReadConnection::open(&db_path, 1, TIMEOUT, TIMEOUT).await;

        assert!(result.is_err(), "read open should fail on a missing db");
        assert!(
            !db_path.exists(),
            "read open must not create the catalog db file"
        );
    }

    #[tokio::test]
    async fn write_open_creates_db() {
        let dir = tempfile::tempdir().unwrap();
        let db_path = dir.path().join("catalog.db");

        let conn = DbWriteConnection::open(&db_path, TIMEOUT, TIMEOUT).await;

        assert!(conn.is_ok(), "write open should succeed");
        assert!(
            db_path.exists(),
            "write open should create the catalog db file"
        );
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;

            assert_eq!(
                std::fs::metadata(&db_path).unwrap().permissions().mode() & 0o777,
                crate::pool::PRIVATE_DATABASE_FILE_MODE
            );
        }
    }

    #[tokio::test]
    async fn deferred_transaction_that_only_reads_allows_another_writer() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("catalog.db");
        let deferred = DbWriteConnection::open(&path, TIMEOUT, TIMEOUT)
            .await
            .unwrap();
        deferred
            .execute_unprepared("CREATE TABLE contended (value INTEGER)")
            .await
            .unwrap();
        let other = DbWriteConnection::open(&path, TIMEOUT, Duration::from_millis(1))
            .await
            .unwrap();

        deferred
            .transaction(|txn| {
                let other = other.clone();
                async move {
                    txn.query_all_raw(Statement::from_string(
                        DbBackend::Sqlite,
                        "SELECT value FROM contended",
                    ))
                    .await?;

                    // Simulate a snapshot lookup that keeps a read transaction open
                    // while another connection needs to write to the catalog.
                    other
                        .inner()
                        .execute_unprepared("INSERT INTO contended VALUES (1)")
                        .await
                        .expect("a read-only transaction should leave the write lock free");

                    Ok::<_, DbErr>((txn, ()))
                }
            })
            .await
            .unwrap();
    }

    #[tokio::test]
    async fn transaction_that_reads_first_can_still_write() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("catalog.db");
        let writer = DbWriteConnection::open(&path, TIMEOUT, TIMEOUT)
            .await
            .unwrap();
        writer
            .execute_unprepared("CREATE TABLE contended (value INTEGER)")
            .await
            .unwrap();

        // Another process's writer, which gives up at once instead of waiting.
        let other = DbWriteConnection::open(&path, TIMEOUT, Duration::from_millis(1))
            .await
            .unwrap();

        let attempts = AtomicUsize::new(0);
        writer
            .transaction_immediate(|txn| {
                attempts.fetch_add(1, Ordering::SeqCst);
                let other = other.clone();

                async move {
                    txn.query_all_raw(Statement::from_string(
                        DbBackend::Sqlite,
                        "SELECT value FROM contended",
                    ))
                    .await?;

                    // A commit here would leave the transaction on a stale snapshot,
                    // which SQLite refuses to write from. The lock is already held, so
                    // the other writer must be refused instead.
                    let refused = other
                        .inner()
                        .execute_unprepared("INSERT INTO contended VALUES (1)")
                        .await;
                    assert!(
                        refused.is_err_and(|error| error.is_sqlite_busy()),
                        "the other writer should find the write lock held"
                    );

                    txn.execute_unprepared("INSERT INTO contended VALUES (2)")
                        .await?;

                    Ok::<_, DbErr>((txn, ()))
                }
            })
            .await
            .unwrap();

        assert_eq!(attempts.load(Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn transaction_that_reads_first_waits_for_another_writer() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("catalog.db");
        let holder = DbWriteConnection::open(&path, TIMEOUT, TIMEOUT)
            .await
            .unwrap();
        holder
            .execute_unprepared("CREATE TABLE contended (value INTEGER)")
            .await
            .unwrap();
        let waiter = DbWriteConnection::open(&path, TIMEOUT, TIMEOUT)
            .await
            .unwrap();

        let held = holder.inner().begin().await.unwrap();
        held.execute_unprepared("INSERT INTO contended VALUES (1)")
            .await
            .unwrap();

        let attempts = Arc::new(AtomicUsize::new(0));
        let waiting = tokio::spawn({
            let attempts = Arc::clone(&attempts);

            async move {
                waiter
                    .transaction_immediate(|txn| {
                        attempts.fetch_add(1, Ordering::SeqCst);

                        async move {
                            let rows = txn
                                .query_all_raw(Statement::from_string(
                                    DbBackend::Sqlite,
                                    "SELECT value FROM contended",
                                ))
                                .await?;
                            txn.execute_unprepared("INSERT INTO contended VALUES (2)")
                                .await?;

                            Ok::<_, DbErr>((txn, rows.len()))
                        }
                    })
                    .await
            }
        });

        // Longer than all retry delays together, so only a wait inside SQLite succeeds.
        tokio::time::sleep(Duration::from_millis(1_500)).await;
        held.commit().await.unwrap();

        let seen = waiting.await.unwrap().unwrap();

        assert_eq!(seen, 1, "the waiter should read the holder's commit");
        assert_eq!(attempts.load(Ordering::SeqCst), 1);
    }
}
