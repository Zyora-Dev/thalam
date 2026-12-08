//! Table definitions against arbitrary bytes.
//!
//! The catalog decoder reads a column count and then that many
//! length-prefixed names. A wrong count or length is how a decoder walks
//! off the end of a buffer.
#![no_main]

use libfuzzer_sys::fuzz_target;
use thalam::catalog::TableDef;
use thalam::value::Value;

fuzz_target!(|data: &[u8]| {
    if let Ok(table) = TableDef::decode(data) {
        // A decoded table must be usable without panicking: key building
        // indexes into the column list using the stored primary key index.
        let _ = table.row_prefix();
        let _ = table.row_key(&Value::Integer(1));
        let _ = table.indexed_columns();
        for column in &table.columns {
            let _ = table.index_key(&column.name, &Value::Integer(1));
            let _ = table.column_index(&column.name);
        }
        let _ = TableDef::decode(&table.encode());
    }
});
