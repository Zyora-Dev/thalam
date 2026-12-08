//! Column values and row encoding.
//!
//! A row is a sequence of [`Value`]s encoded into a B-tree value. The
//! encoding is self-describing — each field carries its own tag — so a row
//! can be read back without consulting the catalog, which keeps decoding
//! independent of schema changes.
//!
//! # Key encoding
//!
//! Row keys must sort correctly as **byte strings**, because that is what
//! the B-tree compares. That is not free for every type:
//!
//! - Integers are stored big-endian with the sign bit flipped, so that
//!   negative numbers sort before positive ones. Little-endian would order
//!   257 before 2, and an unflipped sign bit would put -1 after 1.
//! - Text and blobs sort naturally as bytes.
//! - Floats are not allowed in keys: NaN has no total order, and -0.0 and
//!   0.0 compare equal while encoding differently.

use crate::error::{Error, Result};

/// A single column value.
#[derive(Debug, Clone, PartialEq)]
pub enum Value {
    Null,
    Integer(i64),
    Real(f64),
    Text(String),
    Blob(Vec<u8>),
    Boolean(bool),
}

/// A column's declared type.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DataType {
    Integer,
    Real,
    Text,
    Blob,
    Boolean,
}

impl DataType {
    pub fn name(self) -> &'static str {
        match self {
            DataType::Integer => "INTEGER",
            DataType::Real => "REAL",
            DataType::Text => "TEXT",
            DataType::Blob => "BLOB",
            DataType::Boolean => "BOOLEAN",
        }
    }

    pub fn tag(self) -> u8 {
        match self {
            DataType::Integer => 1,
            DataType::Real => 2,
            DataType::Text => 3,
            DataType::Blob => 4,
            DataType::Boolean => 5,
        }
    }

    pub fn from_tag(b: u8) -> Result<DataType> {
        match b {
            1 => Ok(DataType::Integer),
            2 => Ok(DataType::Real),
            3 => Ok(DataType::Text),
            4 => Ok(DataType::Blob),
            5 => Ok(DataType::Boolean),
            n => Err(Error::Corrupt(format!("unknown data type {n}"))),
        }
    }
}

impl Value {
    pub fn is_null(&self) -> bool {
        matches!(self, Value::Null)
    }

    /// The declared type this value belongs to, or `None` for NULL.
    pub fn data_type(&self) -> Option<DataType> {
        match self {
            Value::Null => None,
            Value::Integer(_) => Some(DataType::Integer),
            Value::Real(_) => Some(DataType::Real),
            Value::Text(_) => Some(DataType::Text),
            Value::Blob(_) => Some(DataType::Blob),
            Value::Boolean(_) => Some(DataType::Boolean),
        }
    }

    /// Whether this value may be stored in a column of type `ty`.
    ///
    /// Integers widen into REAL columns, since rejecting `3` for a REAL
    /// column would surprise anyone who has used SQL before. Nothing else
    /// converts implicitly.
    pub fn fits(&self, ty: DataType) -> bool {
        matches!(
            (self, ty),
            (Value::Null, _)
                | (Value::Integer(_), DataType::Integer | DataType::Real)
                | (Value::Real(_), DataType::Real)
                | (Value::Text(_), DataType::Text)
                | (Value::Blob(_), DataType::Blob)
                | (Value::Boolean(_), DataType::Boolean)
        )
    }

    /// Encode for use in a B-tree key, preserving sort order.
    ///
    /// See the module docs for why integers are transformed.
    pub fn encode_key(&self) -> Result<Vec<u8>> {
        match self {
            Value::Integer(i) => {
                // Flip the sign bit so negatives sort before positives, then
                // store big-endian so byte order matches numeric order.
                let biased = (*i as u64) ^ (1u64 << 63);
                Ok(biased.to_be_bytes().to_vec())
            }
            Value::Text(s) => Ok(s.as_bytes().to_vec()),
            Value::Blob(b) => Ok(b.clone()),
            Value::Boolean(b) => Ok(vec![u8::from(*b)]),
            Value::Real(_) => Err(Error::Sql(
                "REAL columns cannot be used as a key: NaN has no total order".into(),
            )),
            Value::Null => Err(Error::Sql("NULL cannot be used as a key".into())),
        }
    }

    /// Encode as a self-describing field.
    pub fn encode(&self, out: &mut Vec<u8>) {
        match self {
            Value::Null => out.push(0),
            Value::Integer(i) => {
                out.push(1);
                out.extend_from_slice(&i.to_le_bytes());
            }
            Value::Real(f) => {
                out.push(2);
                out.extend_from_slice(&f.to_le_bytes());
            }
            Value::Text(s) => {
                out.push(3);
                out.extend_from_slice(&(s.len() as u32).to_le_bytes());
                out.extend_from_slice(s.as_bytes());
            }
            Value::Blob(b) => {
                out.push(4);
                out.extend_from_slice(&(b.len() as u32).to_le_bytes());
                out.extend_from_slice(b);
            }
            Value::Boolean(b) => {
                out.push(5);
                out.push(u8::from(*b));
            }
        }
    }

    /// Decode one field, returning it and the bytes consumed.
    ///
    /// Every length is checked against the buffer: this data has passed GCM
    /// authentication, so corruption is not expected, but a decoder that
    /// trusts its input turns a bug into a panic in someone's process.
    pub fn decode(buf: &[u8]) -> Result<(Value, usize)> {
        if buf.is_empty() {
            return Err(Error::Corrupt("value: empty buffer".into()));
        }
        match buf[0] {
            0 => Ok((Value::Null, 1)),
            1 => {
                if buf.len() < 9 {
                    return Err(Error::Corrupt("value: truncated integer".into()));
                }
                Ok((
                    Value::Integer(i64::from_le_bytes(buf[1..9].try_into().unwrap())),
                    9,
                ))
            }
            2 => {
                if buf.len() < 9 {
                    return Err(Error::Corrupt("value: truncated real".into()));
                }
                Ok((
                    Value::Real(f64::from_le_bytes(buf[1..9].try_into().unwrap())),
                    9,
                ))
            }
            3 | 4 => {
                if buf.len() < 5 {
                    return Err(Error::Corrupt("value: truncated length".into()));
                }
                let len = u32::from_le_bytes(buf[1..5].try_into().unwrap()) as usize;
                if buf.len() < 5 + len {
                    return Err(Error::Corrupt("value: truncated payload".into()));
                }
                let bytes = &buf[5..5 + len];
                let value = if buf[0] == 3 {
                    Value::Text(
                        String::from_utf8(bytes.to_vec())
                            .map_err(|_| Error::Corrupt("value: invalid utf-8".into()))?,
                    )
                } else {
                    Value::Blob(bytes.to_vec())
                };
                Ok((value, 5 + len))
            }
            5 => {
                if buf.len() < 2 {
                    return Err(Error::Corrupt("value: truncated boolean".into()));
                }
                Ok((Value::Boolean(buf[1] != 0), 2))
            }
            n => Err(Error::Corrupt(format!("value: unknown tag {n}"))),
        }
    }
}

impl std::fmt::Display for Value {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Value::Null => write!(f, "NULL"),
            Value::Integer(i) => write!(f, "{i}"),
            Value::Real(x) => write!(f, "{x}"),
            Value::Text(s) => write!(f, "{s}"),
            Value::Blob(b) => write!(f, "<{} bytes>", b.len()),
            Value::Boolean(b) => write!(f, "{b}"),
        }
    }
}

/// Encode a row's values.
pub fn encode_row(values: &[Value]) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(&(values.len() as u16).to_le_bytes());
    for v in values {
        v.encode(&mut out);
    }
    out
}

/// Decode a row's values.
pub fn decode_row(buf: &[u8]) -> Result<Vec<Value>> {
    if buf.len() < 2 {
        return Err(Error::Corrupt("row: truncated header".into()));
    }
    let count = u16::from_le_bytes(buf[0..2].try_into().unwrap()) as usize;
    let mut values = Vec::with_capacity(count);
    let mut pos = 2;
    for _ in 0..count {
        let (value, used) = Value::decode(&buf[pos..])?;
        values.push(value);
        pos += used;
    }
    Ok(values)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn values_roundtrip() {
        let values = vec![
            Value::Null,
            Value::Integer(-42),
            Value::Real(3.5),
            Value::Text("नमस्ते".into()),
            Value::Blob(vec![0, 255, 0]),
            Value::Boolean(true),
        ];
        assert_eq!(decode_row(&encode_row(&values)).unwrap(), values);
    }

    /// The property that makes integer primary keys work.
    #[test]
    fn integer_keys_sort_numerically() {
        let mut encoded: Vec<Vec<u8>> = [-1000i64, -1, 0, 1, 2, 257, i64::MAX, i64::MIN]
            .iter()
            .map(|i| Value::Integer(*i).encode_key().unwrap())
            .collect();
        encoded.sort();

        let expected: Vec<Vec<u8>> = [i64::MIN, -1000, -1, 0, 1, 2, 257, i64::MAX]
            .iter()
            .map(|i| Value::Integer(*i).encode_key().unwrap())
            .collect();
        assert_eq!(encoded, expected, "byte order must match numeric order");
    }

    #[test]
    fn text_keys_sort_lexicographically() {
        let mut keys: Vec<Vec<u8>> = ["banana", "apple", "cherry"]
            .iter()
            .map(|s| Value::Text(s.to_string()).encode_key().unwrap())
            .collect();
        keys.sort();
        assert_eq!(keys[0], b"apple");
        assert_eq!(keys[2], b"cherry");
    }

    #[test]
    fn floats_and_nulls_are_rejected_as_keys() {
        assert!(Value::Real(1.0).encode_key().is_err());
        assert!(Value::Null.encode_key().is_err());
    }

    #[test]
    fn type_checking_allows_int_into_real() {
        assert!(Value::Integer(3).fits(DataType::Real));
        assert!(!Value::Real(3.0).fits(DataType::Integer));
        assert!(Value::Null.fits(DataType::Text));
        assert!(!Value::Text("x".into()).fits(DataType::Integer));
    }

    #[test]
    fn decode_rejects_truncated_rows() {
        let encoded = encode_row(&[Value::Text("hello".into()), Value::Integer(1)]);
        for cut in 1..encoded.len() {
            assert!(
                decode_row(&encoded[0..cut]).is_err(),
                "accepted cut at {cut}"
            );
        }
    }

    #[test]
    fn empty_row_roundtrips() {
        assert_eq!(decode_row(&encode_row(&[])).unwrap(), vec![]);
    }
}
