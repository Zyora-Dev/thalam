//! The zero-copy node reader against arbitrary bytes.
//!
//! `NodeRef` walks encoded bytes in place rather than decoding into owned
//! vectors, which means it does its own bounds arithmetic on lengths that
//! came from the buffer. That arithmetic is the part most likely to be
//! wrong, and the part a slice index would turn into a panic.
#![no_main]

use libfuzzer_sys::fuzz_target;
use thalam::node::NodeRef;

fuzz_target!(|data: &[u8]| {
    if let Ok(node) = NodeRef::new(data) {
        if node.is_leaf() {
            let _ = node.leaf_get(b"probe");
            let _ = node.leaf_entries();
            let _ = node.next_leaf();
        } else {
            let _ = node.child_for(b"probe");
            let _ = node.first_child();
        }
        let _ = node.len();
    }
});
