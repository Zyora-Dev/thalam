//! WAL tests, with emphasis on crash injection.
//!
//! A WAL that works when nothing goes wrong is not a WAL. These tests kill
//! the log at arbitrary byte offsets — mid-header, mid-body, mid-tag — and
//! assert the invariant that matters: **committed data survives, uncommitted
//! data leaves no trace, and the log is always left appendable.**

use std::fs;

use tempfile::tempdir;
use thalam::wal::{RecordKind, Wal, REC_HEADER_SIZE, WAL_HEADER_SIZE};
use thalam::{Key, PageType};

fn key() -> Key {
    Key::from_bytes([77u8; 32])
}

#[test]
fn append_and_replay_committed_records() {
    let dir = tempdir().unwrap();
    let path = dir.path().join("t.wal");
    {
        let mut w = Wal::open(&path, &key()).unwrap();
        w.log_page(1, PageType::BTreeLeaf, b"first").unwrap();
        w.log_page(2, PageType::BTreeLeaf, b"second").unwrap();
        w.commit().unwrap();
    }
    let mut w = Wal::open(&path, &key()).unwrap();
    let recs = w.records_to_replay().unwrap();
    assert_eq!(recs.len(), 3);
    assert_eq!(recs[0].body, b"first");
    assert_eq!(recs[1].body, b"second");
    assert_eq!(recs[2].kind, RecordKind::Commit);
}

/// The central WAL guarantee: work that was never committed must not come
/// back after a crash.
#[test]
fn uncommitted_records_are_not_replayed() {
    let dir = tempdir().unwrap();
    let path = dir.path().join("t.wal");
    {
        let mut w = Wal::open(&path, &key()).unwrap();
        w.log_page(1, PageType::BTreeLeaf, b"committed").unwrap();
        w.commit().unwrap();
        // This transaction never commits — simulating a crash mid-write.
        w.log_page(2, PageType::BTreeLeaf, b"GHOST_DATA").unwrap();
        w.sync().unwrap();
    }
    let mut w = Wal::open(&path, &key()).unwrap();
    let recs = w.records_to_replay().unwrap();
    assert_eq!(recs.len(), 2, "only the committed txn plus its commit");
    assert!(!recs.iter().any(|r| r.body == b"GHOST_DATA"));
}

#[test]
fn empty_log_replays_nothing() {
    let dir = tempdir().unwrap();
    let path = dir.path().join("t.wal");
    let mut w = Wal::open(&path, &key()).unwrap();
    assert_eq!(w.records_to_replay().unwrap().len(), 0);
    assert_eq!(w.last_commit_lsn(), 0);
}

/// Truncate the log at every byte offset and assert it always reopens with
/// committed data intact. This is the test that finds torn-write bugs.
#[test]
fn crash_at_every_offset_preserves_committed_data() {
    let dir = tempdir().unwrap();
    let source = dir.path().join("source.wal");
    {
        let mut w = Wal::open(&source, &key()).unwrap();
        w.log_page(1, PageType::BTreeLeaf, b"durable one").unwrap();
        w.log_page(2, PageType::BTreeLeaf, b"durable two").unwrap();
        w.commit().unwrap();
        // Uncommitted tail, the part a crash should erase.
        w.log_page(3, PageType::BTreeLeaf, b"UNCOMMITTED").unwrap();
        w.log_page(4, PageType::BTreeLeaf, b"ALSO_UNCOMMITTED")
            .unwrap();
        w.sync().unwrap();
    }
    let full = fs::read(&source).unwrap();

    // Byte offset at which the commit record ends; truncations at or past it
    // must preserve both committed pages.
    let commit_end = {
        let mut w = Wal::open(&source, &key()).unwrap();
        let recs = w.records_to_replay().unwrap();
        assert_eq!(recs.len(), 3);
        WAL_HEADER_SIZE
            + recs
                .iter()
                .map(|r| REC_HEADER_SIZE + r.body.len() + 16)
                .sum::<usize>()
    };

    for cut in WAL_HEADER_SIZE..full.len() {
        let path = dir.path().join(format!("cut_{cut}.wal"));
        fs::write(&path, &full[0..cut]).unwrap();

        let mut w =
            Wal::open(&path, &key()).unwrap_or_else(|e| panic!("reopen failed at cut {cut}: {e}"));
        let recs = w
            .records_to_replay()
            .unwrap_or_else(|e| panic!("replay failed at cut {cut}: {e}"));

        // Nothing uncommitted ever surfaces, at any truncation point.
        assert!(
            !recs
                .iter()
                .any(|r| r.body.starts_with(b"UNCOMMITTED")
                    || r.body.starts_with(b"ALSO_UNCOMMITTED")),
            "uncommitted data replayed at cut {cut}"
        );

        if cut >= commit_end {
            assert_eq!(recs.len(), 3, "committed data lost at cut {cut}");
            assert_eq!(recs[0].body, b"durable one");
            assert_eq!(recs[1].body, b"durable two");
        }

        // And the log must still be usable, not just readable.
        w.log_page(9, PageType::BTreeLeaf, b"after recovery")
            .unwrap();
        w.commit().unwrap();
    }
}

/// Flip a byte inside a committed record's body: authentication must catch
/// it rather than replaying corrupt data.
#[test]
fn corrupted_record_body_is_detected() {
    let dir = tempdir().unwrap();
    let path = dir.path().join("t.wal");
    {
        let mut w = Wal::open(&path, &key()).unwrap();
        w.log_page(1, PageType::BTreeLeaf, b"authentic payload")
            .unwrap();
        w.commit().unwrap();
    }
    let mut raw = fs::read(&path).unwrap();
    raw[WAL_HEADER_SIZE + REC_HEADER_SIZE + 2] ^= 0x01;
    fs::write(&path, &raw).unwrap();

    // The tear is found during the open scan, so the corrupt record and
    // everything after it is discarded rather than trusted.
    let mut w = Wal::open(&path, &key()).unwrap();
    let recs = w.records_to_replay().unwrap();
    assert!(!recs.iter().any(|r| r.body == b"authentic payload"));
}

#[test]
fn wrong_key_cannot_replay() {
    let dir = tempdir().unwrap();
    let path = dir.path().join("t.wal");
    {
        let mut w = Wal::open(&path, &key()).unwrap();
        w.log_page(1, PageType::BTreeLeaf, b"secret").unwrap();
        w.commit().unwrap();
    }
    let mut w = Wal::open(&path, &Key::from_bytes([1u8; 32])).unwrap();
    assert_eq!(
        w.records_to_replay().unwrap().len(),
        0,
        "wrong key must not yield plaintext"
    );
}

/// The WAL protects the same data as the pager, so it must leak no more.
#[test]
fn wal_contents_are_encrypted_on_disk() {
    let dir = tempdir().unwrap();
    let path = dir.path().join("t.wal");
    let secret = b"SALARY_FIGURE_CONFIDENTIAL_9876543";
    {
        let mut w = Wal::open(&path, &key()).unwrap();
        for i in 0..10 {
            w.log_page(i, PageType::BTreeLeaf, secret).unwrap();
        }
        w.commit().unwrap();
    }
    let raw = fs::read(&path).unwrap();
    assert!(!raw.windows(secret.len()).any(|w| w == secret));
    assert!(!raw.windows(12).any(|w| w == &secret[0..12]));
}

/// LSNs must never restart after a reset, or WAL nonces repeat under one key.
#[test]
fn reset_does_not_rewind_lsn() {
    let dir = tempdir().unwrap();
    let path = dir.path().join("t.wal");
    let mut w = Wal::open(&path, &key()).unwrap();
    w.log_page(1, PageType::BTreeLeaf, b"before").unwrap();
    w.commit().unwrap();
    let before = w.next_lsn();

    w.reset().unwrap();
    assert!(
        w.next_lsn() >= before,
        "LSN rewound: {before} -> {}",
        w.next_lsn()
    );
    assert_eq!(w.last_commit_lsn(), 0);
    assert_eq!(w.records_to_replay().unwrap().len(), 0);
}

#[test]
fn lsns_are_monotonic_across_reopen() {
    let dir = tempdir().unwrap();
    let path = dir.path().join("t.wal");
    let first = {
        let mut w = Wal::open(&path, &key()).unwrap();
        w.log_page(1, PageType::BTreeLeaf, b"a").unwrap();
        w.commit().unwrap()
    };
    let mut w = Wal::open(&path, &key()).unwrap();
    let second = w.log_page(2, PageType::BTreeLeaf, b"b").unwrap();
    assert!(second > first, "{second} should exceed {first}");
}

/// Every WAL record must use a distinct nonce, checked by reading LSNs back
/// off disk rather than trusting in-memory state.
#[test]
fn wal_nonces_never_repeat() {
    use std::collections::HashSet;
    let dir = tempdir().unwrap();
    let path = dir.path().join("t.wal");
    let mut w = Wal::open(&path, &key()).unwrap();
    let mut seen = HashSet::new();
    for i in 0..300u32 {
        let lsn = w
            .log_page(i, PageType::BTreeLeaf, &i.to_le_bytes())
            .unwrap();
        assert!(seen.insert(lsn), "LSN {lsn} reused");
    }
    w.commit().unwrap();
    let recs = w.records_to_replay().unwrap();
    let on_disk: HashSet<u64> = recs.iter().map(|r| r.lsn).collect();
    assert_eq!(on_disk.len(), recs.len(), "duplicate LSN on disk");
}

#[test]
fn large_payloads_roundtrip() {
    let dir = tempdir().unwrap();
    let path = dir.path().join("t.wal");
    let big = vec![0xCD; thalam::MAX_PAYLOAD];
    let mut w = Wal::open(&path, &key()).unwrap();
    w.log_page(1, PageType::BTreeLeaf, &big).unwrap();
    w.commit().unwrap();
    let recs = w.records_to_replay().unwrap();
    assert_eq!(recs[0].body, big);
}

#[test]
fn non_wal_file_is_rejected() {
    let dir = tempdir().unwrap();
    let path = dir.path().join("bad.wal");
    fs::write(&path, vec![0xFFu8; 128]).unwrap();
    assert!(Wal::open(&path, &key()).is_err());
}

#[test]
fn page_type_survives_the_log() {
    let dir = tempdir().unwrap();
    let path = dir.path().join("t.wal");
    let mut w = Wal::open(&path, &key()).unwrap();
    w.log_page(1, PageType::Extension(99), b"vector node")
        .unwrap();
    w.commit().unwrap();
    let recs = w.records_to_replay().unwrap();
    assert_eq!(recs[0].page_type, PageType::Extension(99));
}
