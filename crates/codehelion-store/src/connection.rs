//! The one place a `SQLite` connection is opened.
//!
//! The database a command opens can be a file the scanned tree supplied, so
//! every connection distrusts the schema it finds: a function with side
//! effects cannot be called from a view, trigger or constraint, and ordinary
//! SQL cannot rewrite the schema or corrupt the file. Whether every schema
//! object is one this build created is checked separately, before any other
//! statement runs (see `schema::validate_existing`).

#![allow(
    clippy::redundant_pub_crate,
    reason = "the private connection module exposes its openers only to the store"
)]

use std::path::Path;
use std::time::Duration;

use rusqlite::config::DbConfig;
use rusqlite::{Connection, OpenFlags};

use crate::StoreError;

/// Time one local connection waits for another codehelion writer to finish.
pub(crate) const SQLITE_BUSY_TIMEOUT: Duration = Duration::from_secs(5);

/// The name `SQLite` reads as a private in-memory database.
const IN_MEMORY: &str = ":memory:";

/// Open `path` with `flags`, distrusting its schema.
///
/// # Errors
///
/// Returns any underlying database error.
pub(crate) fn connect(path: &Path, flags: OpenFlags) -> Result<Connection, StoreError> {
    let conn = Connection::open_with_flags(path, flags)?;
    conn.set_db_config(DbConfig::SQLITE_DBCONFIG_TRUSTED_SCHEMA, false)?;
    conn.set_db_config(DbConfig::SQLITE_DBCONFIG_DEFENSIVE, true)?;
    conn.busy_timeout(SQLITE_BUSY_TIMEOUT)?;
    Ok(conn)
}

/// Open a private in-memory database under the same distrust.
///
/// # Errors
///
/// Returns any underlying database error.
pub(crate) fn connect_in_memory() -> Result<Connection, StoreError> {
    connect(Path::new(IN_MEMORY), OpenFlags::default())
}
