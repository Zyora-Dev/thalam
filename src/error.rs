use std::io;
use thiserror::Error;

/// Errors returned by the Thalam storage engine.
#[derive(Debug, Error)]
pub enum Error {
    #[error("io: {0}")]
    Io(#[from] io::Error),

    /// The file does not begin with the Thalam magic bytes.
    #[error("not a thalam database file")]
    BadMagic,

    /// The on-disk format version is newer than this build understands.
    #[error("unsupported format version {found} (this build supports {supported})")]
    UnsupportedVersion { found: u16, supported: u16 },

    /// Page size in the file header is not one we support.
    #[error("unsupported page size {0}")]
    UnsupportedPageSize(u32),

    /// Ciphertext failed GCM authentication, or the header checksum did not
    /// match. Either the key is wrong or the page has been altered.
    ///
    /// Deliberately does not distinguish the two: telling an attacker which
    /// of "wrong key" and "tampered page" occurred is a free oracle.
    #[error("page {0} failed authentication (wrong key or corrupt page)")]
    Decrypt(u32),

    /// A page's header did not survive the CRC check.
    #[error("page {0} header checksum mismatch")]
    Checksum(u32),

    /// Read of a page beyond the end of the file.
    #[error("page {0} is out of range")]
    PageOutOfRange(u32),

    /// Payload handed to write_page exceeds the usable page body.
    #[error("payload is {len} bytes, maximum is {max}")]
    PayloadTooLarge { len: usize, max: usize },

    /// The per-page write counter is about to wrap. Continuing would reuse a
    /// GCM nonce, so we refuse instead.
    #[error("page {0} write counter exhausted; re-key required")]
    CounterExhausted(u32),

    /// Another process holds the database open.
    ///
    /// Thalam has a single writer, and this is how that is enforced across
    /// processes. Without it two programs would write to one file and
    /// corrupt it with no error at all.
    #[error(
        "database {path} is open in another process or handle. \
         Thalam allows one writer at a time; close the other one first."
    )]
    Locked {
        path: String,
        /// The underlying OS message. Not in the displayed error, which a
        /// user reads: "Resource temporarily unavailable" explains
        /// nothing. Kept for diagnostics.
        reason: String,
    },

    /// Key material was not supplied or could not be read.
    #[error("key error: {0}")]
    Key(String),

    /// The database has reached the maximum page count representable in the
    /// nonce space. Allocating further would risk nonce reuse.
    #[error("database full: {0} pages is the maximum (64 GiB)")]
    DatabaseFull(u32),

    /// A WAL record was malformed or truncated.
    #[error("wal: {0}")]
    Wal(String),

    /// The page belongs to a scope whose key this handle does not hold.
    ///
    /// Not a denied permission: the bytes cannot be decrypted at all.
    #[error("page belongs to a locked scope ({})", hex8(.0))]
    ScopeLocked([u8; 8]),

    /// A write was attempted with a read-only scope key.
    #[error("scope {0} is read-only")]
    ReadOnlyScope(String),

    /// The secret supplied for a scope did not unwrap its key.
    ///
    /// Indistinguishable from a tampered entry by design: saying which
    /// would hand an attacker an oracle.
    #[error("wrong secret for scope {0}, or the keyring entry was altered")]
    WrongScopeSecret(String),

    /// No keyring entry exists for the requested scope.
    #[error("scope {0} has no key in this database")]
    UnknownScope(String),

    /// The keyring page is full.
    #[error("keyring is full ({0} scopes)")]
    KeyringFull(usize),

    /// A key exceeded the inline limit.
    #[error("key is {len} bytes, maximum is {max}")]
    KeyTooLong { len: usize, max: usize },

    /// An encoded node exceeded the page body.
    #[error("node is {len} bytes, maximum is {max}")]
    NodeTooLarge { len: usize, max: usize },

    /// A SQL statement was invalid, unsupported, or referred to something
    /// that does not exist.
    #[error("sql: {0}")]
    Sql(String),

    /// Structurally invalid data that passed authentication.
    #[error("corrupt: {0}")]
    Corrupt(String),
}

fn hex8(id: &[u8; 8]) -> String {
    id.iter().map(|b| format!("{b:02x}")).collect()
}

pub type Result<T> = std::result::Result<T, Error>;
