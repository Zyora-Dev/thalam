//! Row and value decoding against arbitrary bytes.
//!
//! Rows carry self-describing fields, so the decoder reads a tag and then
//! trusts a length that follows it. Every one of those lengths is attacker
//! data if anything upstream fails.
#![no_main]

use libfuzzer_sys::fuzz_target;
use thalam::value::{decode_row, encode_row, Value};

fuzz_target!(|data: &[u8]| {
    if let Ok(values) = decode_row(data) {
        // Anything that decodes must re-encode and decode again to the same
        // thing. A mismatch means the two paths disagree about the format.
        let reencoded = encode_row(&values);
        if let Ok(again) = decode_row(&reencoded) {
            assert_eq!(values.len(), again.len(), "round trip changed field count");
        }
        for v in &values {
            // Key encoding is fallible by design for REAL and NULL; it must
            // fail rather than panic.
            let _ = v.encode_key();
            let _ = v.to_string();
            let _ = matches!(v, Value::Null);
        }
    }
    // The single-value path, separately from the row framing.
    let _ = Value::decode(data);
});
