//! # Thalam
//!
//! A lightweight embedded SQL database that is encrypted by default.
//!
//! `thalam` means *base* — the layer everything else sits on.
//!
//! ## Status
//!
//! Early. The pager and write-ahead log are implemented: a single file of
//! 4 KiB pages with every body sealed under AES-256-GCM, and an encrypted
//! WAL that makes a crash survivable. Above them, the B-tree, transactions
//! and SQL are not written yet.
//!
//! **Do not store data you cannot lose.** Nothing here has earned that trust
//! yet, and saying otherwise would be the most damaging thing a database
//! could claim falsely.
//!
//! ## Design
//!
//! - **Encrypted by default.** There is no constructor that opens a database
//!   without a key, and no code path that writes a page body in the clear.
//! - **Single file.** One path on disk, no server, no configuration.
//! - **4 KiB pages**, matching the OS page size.
//! - **Derived nonces.** Never random: `(page_id, write_counter)`, so a nonce
//!   cannot repeat under one key even across a crash.
//! - **Headers are authenticated.** The plaintext page header is passed to
//!   GCM as associated data, so a page cannot be moved, replayed or edited
//!   without the tag failing.
//! - **Extensible page types.** Discriminants from 64 up belong to
//!   extensions, which is how the vector index addon will store its pages
//!   without the core engine knowing what a vector is.
//!
//! ## What this does not protect against
//!
//! Being precise here matters more than sounding strong:
//!
//! - **A compromised host while the database is open.** The key is in memory.
//! - **Metadata.** File size, page count, page types and write frequency are
//!   visible without the key. Access patterns leak.
//! - **The forthcoming vector index.** An HNSW graph over encrypted vectors
//!   reveals distance relationships between them. That is an open research
//!   problem and will be documented, not quietly claimed away.
//! - **Key management.** Thalam does not decide where your key lives.
//!
//! ## Example
//!
//! ```no_run
//! use thalam::{Key, PageType, Pager, random_salt};
//!
//! # fn main() -> thalam::Result<()> {
//! let salt = random_salt();
//! let key = Key::derive(b"a passphrase", &salt)?;
//!
//! let mut pager = Pager::create("example.db", &key, salt)?;
//! let page = pager.alloc_page()?;
//! pager.write_page(page, PageType::BTreeLeaf, b"hello thalam")?;
//! pager.sync()?;
//!
//! let (kind, data) = pager.read_page(page)?;
//! assert_eq!(kind, PageType::BTreeLeaf);
//! assert_eq!(data, b"hello thalam");
//! # Ok(())
//! # }
//! ```

#![forbid(unsafe_code)]
#![warn(missing_debug_implementations)]

pub mod btree;
pub mod catalog;
pub mod crypto;
pub mod db;
pub mod error;
pub mod hnsw;
pub mod keyring;
pub mod lock;
pub mod node;
pub mod overflow;
pub mod page;
pub mod pager;
pub mod scope;
pub mod sql;
pub mod value;
pub mod vector;
pub mod wal;

pub use btree::{BTree, TreeStats};
pub use crypto::Key;
pub use db::Db;
pub use error::{Error, Result};
pub use keyring::KdfCost;
pub use page::{PageType, MAX_PAYLOAD, PAGE_SIZE};
pub use pager::{random_salt, Pager};
pub use scope::{Capability, Scope};
pub use sql::{Outcome, Sql};
pub use value::{DataType, Value};
pub use vector::{Metric, Vector};
pub use wal::{Record, RecordKind, Wal};
