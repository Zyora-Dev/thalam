//! The node decoder against arbitrary bytes.
//!
//! Pages are authenticated with AES-GCM before they reach this, so a
//! malformed node should be unreachable in practice. That is exactly why it
//! is worth fuzzing: the decoder is the last line between a bug anywhere
//! else -- a key confusion, a format change, a torn write that somehow
//! passes -- and a panic inside someone's application process.
//!
//! The target asserts nothing about what it decodes. Returning an error is
//! correct; panicking is not.
#![no_main]

use libfuzzer_sys::fuzz_target;
use thalam::node::Node;

fuzz_target!(|data: &[u8]| {
    if let Ok(node) = Node::decode(data) {
        // A node that decoded must survive being used. Re-encoding exercises
        // the inverse path, and a mismatch means decode accepted something
        // encode cannot produce.
        if let Ok(encoded) = node.encode() {
            let _ = Node::decode(&encoded);
        }
        // Searching must not panic on whatever keys came out.
        let _ = node.search(b"probe");
        if !node.is_leaf() {
            let _ = node.child_for(b"probe");
        }
    }
});
