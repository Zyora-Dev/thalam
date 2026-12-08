//! Table definitions, stored in the database itself.
//!
//! The catalog lives under the `schema:` key prefix in the same B-tree as
//! the data. That is deliberate: a schema change is then an ordinary
//! write, which means it goes through the WAL, commits atomically with the
//! data it describes, and is sealed under the same scope key.
//!
//! ```text
//!   schema:users           -> encoded TableDef
//!   users:<pk>             -> encoded row
//!   idx:users.email:<v>    -> encoded primary key
//! ```

use crate::error::{Error, Result};
use crate::value::{DataType, Value};

/// Key prefix for catalog entries.
pub const SCHEMA_PREFIX: &[u8] = b"schema:";

/// Separator between a prefix and a key within it.
pub const SEP: u8 = b':';

/// A column definition.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Column {
    pub name: String,
    pub data_type: DataType,
    pub nullable: bool,
    pub primary_key: bool,
    pub unique: bool,
}

/// A table definition.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TableDef {
    pub name: String,
    pub columns: Vec<Column>,
    /// Index of the primary key column, if one was declared.
    pub primary_key: Option<usize>,
    /// Next value for an implicit rowid, used when no primary key exists.
    pub next_rowid: i64,
}

impl TableDef {
    /// Position of a column by name.
    pub fn column_index(&self, name: &str) -> Option<usize> {
        self.columns
            .iter()
            .position(|c| c.name.eq_ignore_ascii_case(name))
    }

    pub fn column(&self, name: &str) -> Option<&Column> {
        self.column_index(name).map(|i| &self.columns[i])
    }

    /// Key prefix under which this table's rows live.
    pub fn row_prefix(&self) -> Vec<u8> {
        let mut p = self.name.as_bytes().to_vec();
        p.push(SEP);
        p
    }

    /// Full row key for a primary key value.
    pub fn row_key(&self, pk: &Value) -> Result<Vec<u8>> {
        let mut key = self.row_prefix();
        key.extend_from_slice(&pk.encode_key()?);
        Ok(key)
    }

    /// Key prefix for an index on a column.
    pub fn index_prefix(&self, column: &str) -> Vec<u8> {
        let mut p = b"idx:".to_vec();
        p.extend_from_slice(self.name.as_bytes());
        p.push(b'.');
        p.extend_from_slice(column.as_bytes());
        p.push(SEP);
        p
    }

    /// Full index key for a column value.
    pub fn index_key(&self, column: &str, value: &Value) -> Result<Vec<u8>> {
        let mut key = self.index_prefix(column);
        key.extend_from_slice(&value.encode_key()?);
        Ok(key)
    }

    /// Catalog key for this table.
    pub fn catalog_key(name: &str) -> Vec<u8> {
        let mut key = SCHEMA_PREFIX.to_vec();
        key.extend_from_slice(name.as_bytes());
        key
    }

    /// Columns that carry a secondary index: anything UNIQUE that is not
    /// the primary key, since the primary key is the row key itself.
    pub fn indexed_columns(&self) -> Vec<&Column> {
        self.columns
            .iter()
            .filter(|c| {
                // A secondary index is an ordered mapping from value to row
                // key, and vectors have no total order -- which is exactly
                // why they are searched by distance instead.
                c.unique && !c.primary_key && c.data_type.dimension().is_none()
            })
            .collect()
    }

    /// Columns holding vectors, with their dimensions.
    pub fn vector_columns(&self) -> Vec<(usize, &Column, usize)> {
        self.columns
            .iter()
            .enumerate()
            .filter_map(|(i, c)| c.data_type.dimension().map(|d| (i, c, d)))
            .collect()
    }

    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::new();
        out.push(1); // catalog format version
        out.extend_from_slice(&(self.name.len() as u16).to_le_bytes());
        out.extend_from_slice(self.name.as_bytes());
        out.extend_from_slice(&(self.columns.len() as u16).to_le_bytes());
        for c in &self.columns {
            out.extend_from_slice(&(c.name.len() as u16).to_le_bytes());
            out.extend_from_slice(c.name.as_bytes());
            out.push(c.data_type.tag());
            // Carries VECTOR(n)'s dimension; zero for every other type.
            out.extend_from_slice(&c.data_type.tag_parameter().to_le_bytes());
            let mut flags = 0u8;
            if c.nullable {
                flags |= 0b001;
            }
            if c.primary_key {
                flags |= 0b010;
            }
            if c.unique {
                flags |= 0b100;
            }
            out.push(flags);
        }
        out.push(match self.primary_key {
            Some(_) => 1,
            None => 0,
        });
        out.extend_from_slice(&(self.primary_key.unwrap_or(0) as u16).to_le_bytes());
        out.extend_from_slice(&self.next_rowid.to_le_bytes());
        out
    }

    pub fn decode(buf: &[u8]) -> Result<TableDef> {
        let mut pos = 0;
        let need = |pos: usize, n: usize, what: &str| -> Result<()> {
            if pos + n > buf.len() {
                return Err(Error::Corrupt(format!("catalog: truncated {what}")));
            }
            Ok(())
        };

        need(pos, 1, "version")?;
        if buf[0] != 1 {
            return Err(Error::Corrupt(format!(
                "catalog: unsupported version {}",
                buf[0]
            )));
        }
        pos += 1;

        need(pos, 2, "name length")?;
        let name_len = u16::from_le_bytes(buf[pos..pos + 2].try_into().unwrap()) as usize;
        pos += 2;
        need(pos, name_len, "name")?;
        let name = String::from_utf8(buf[pos..pos + name_len].to_vec())
            .map_err(|_| Error::Corrupt("catalog: table name not utf-8".into()))?;
        pos += name_len;

        need(pos, 2, "column count")?;
        let col_count = u16::from_le_bytes(buf[pos..pos + 2].try_into().unwrap()) as usize;
        pos += 2;

        let mut columns = Vec::with_capacity(col_count);
        for _ in 0..col_count {
            need(pos, 2, "column name length")?;
            let len = u16::from_le_bytes(buf[pos..pos + 2].try_into().unwrap()) as usize;
            pos += 2;
            need(pos, len + 6, "column")?;
            let cname = String::from_utf8(buf[pos..pos + len].to_vec())
                .map_err(|_| Error::Corrupt("catalog: column name not utf-8".into()))?;
            pos += len;
            let tag = buf[pos];
            pos += 1;
            let parameter = u32::from_le_bytes(buf[pos..pos + 4].try_into().unwrap());
            pos += 4;
            let data_type = DataType::from_tag(tag, parameter)?;
            let flags = buf[pos];
            pos += 1;
            columns.push(Column {
                name: cname,
                data_type,
                nullable: flags & 0b001 != 0,
                primary_key: flags & 0b010 != 0,
                unique: flags & 0b100 != 0,
            });
        }

        need(pos, 11, "trailer")?;
        let has_pk = buf[pos] == 1;
        pos += 1;
        let pk_index = u16::from_le_bytes(buf[pos..pos + 2].try_into().unwrap()) as usize;
        pos += 2;
        let next_rowid = i64::from_le_bytes(buf[pos..pos + 8].try_into().unwrap());

        if has_pk && pk_index >= columns.len() {
            return Err(Error::Corrupt(
                "catalog: primary key index out of range".into(),
            ));
        }

        Ok(TableDef {
            name,
            columns,
            primary_key: if has_pk { Some(pk_index) } else { None },
            next_rowid,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn users() -> TableDef {
        TableDef {
            name: "users".into(),
            columns: vec![
                Column {
                    name: "id".into(),
                    data_type: DataType::Integer,
                    nullable: false,
                    primary_key: true,
                    unique: true,
                },
                Column {
                    name: "name".into(),
                    data_type: DataType::Text,
                    nullable: false,
                    primary_key: false,
                    unique: false,
                },
                Column {
                    name: "email".into(),
                    data_type: DataType::Text,
                    nullable: true,
                    primary_key: false,
                    unique: true,
                },
            ],
            primary_key: Some(0),
            next_rowid: 1,
        }
    }

    #[test]
    fn table_roundtrips() {
        let t = users();
        assert_eq!(TableDef::decode(&t.encode()).unwrap(), t);
    }

    #[test]
    fn column_lookup_is_case_insensitive() {
        let t = users();
        assert_eq!(t.column_index("EMAIL"), Some(2));
        assert_eq!(t.column_index("missing"), None);
    }

    #[test]
    fn keys_are_prefixed_by_table() {
        let t = users();
        let key = t.row_key(&Value::Integer(42)).unwrap();
        assert!(key.starts_with(b"users:"));

        let idx = t.index_key("email", &Value::Text("a@b.c".into())).unwrap();
        assert!(idx.starts_with(b"idx:users.email:"));
    }

    #[test]
    fn row_keys_sort_by_primary_key() {
        let t = users();
        let mut keys: Vec<Vec<u8>> = [300i64, -5, 1, 20]
            .iter()
            .map(|i| t.row_key(&Value::Integer(*i)).unwrap())
            .collect();
        keys.sort();
        assert_eq!(keys[0], t.row_key(&Value::Integer(-5)).unwrap());
        assert_eq!(keys[3], t.row_key(&Value::Integer(300)).unwrap());
    }

    #[test]
    fn only_non_pk_unique_columns_are_indexed() {
        let t = users();
        let indexed: Vec<&str> = t
            .indexed_columns()
            .iter()
            .map(|c| c.name.as_str())
            .collect();
        assert_eq!(indexed, vec!["email"], "pk needs no secondary index");
    }

    #[test]
    fn decode_rejects_truncated_input() {
        let encoded = users().encode();
        for cut in 0..encoded.len() {
            assert!(
                TableDef::decode(&encoded[0..cut]).is_err(),
                "accepted cut {cut}"
            );
        }
    }

    #[test]
    fn table_without_primary_key_roundtrips() {
        let t = TableDef {
            name: "logs".into(),
            columns: vec![Column {
                name: "msg".into(),
                data_type: DataType::Text,
                nullable: true,
                primary_key: false,
                unique: false,
            }],
            primary_key: None,
            next_rowid: 7,
        };
        let decoded = TableDef::decode(&t.encode()).unwrap();
        assert_eq!(decoded.primary_key, None);
        assert_eq!(decoded.next_rowid, 7);
    }
}
