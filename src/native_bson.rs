// SPDX-License-Identifier: AGPL-3.0-only
//! Bounded BSON decoding for native database replies. Embedded code is never executed.
use crate::native_wire::Error;
use serde_json::{Map, Value, json};
struct Cursor<'a>(&'a [u8]);
impl<'a> Cursor<'a> {
    fn take(&mut self, length: usize) -> Result<&'a [u8], Error> {
        let bytes = self.0.get(..length).ok_or(Error::InvalidResponse)?;
        self.0 = &self.0[length..];
        Ok(bytes)
    }
    fn byte(&mut self) -> Result<u8, Error> {
        Ok(self.take(1)?[0])
    }
    fn int(&mut self) -> Result<i32, Error> {
        Ok(i32::from_le_bytes(
            self.take(4)?
                .try_into()
                .map_err(|_| Error::InvalidResponse)?,
        ))
    }
    fn size(&mut self) -> Result<usize, Error> {
        let size = self.int()?;
        if !(0..=32768).contains(&size) {
            return Err(Error::ByteLimit);
        }
        Ok(size as usize)
    }
    fn cstring(&mut self) -> Result<String, Error> {
        let end = self
            .0
            .iter()
            .position(|b| *b == 0)
            .ok_or(Error::InvalidResponse)?;
        if end > 512 {
            return Err(Error::ByteLimit);
        }
        let value = text(self.take(end)?)?;
        self.take(1)?;
        Ok(value)
    }
    fn string(&mut self) -> Result<String, Error> {
        let size = self.size()?;
        if size == 0 {
            return Err(Error::InvalidResponse);
        }
        let bytes = self.take(size)?;
        if bytes.last() != Some(&0) {
            return Err(Error::InvalidResponse);
        }
        text(&bytes[..size - 1])
    }
}
fn text(bytes: &[u8]) -> Result<String, Error> {
    std::str::from_utf8(bytes)
        .map(str::to_owned)
        .map_err(|_| Error::InvalidResponse)
}
fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}
fn document(
    cursor: &mut Cursor<'_>,
    depth: usize,
    entries: &mut usize,
) -> Result<Map<String, Value>, Error> {
    if depth > 8 {
        return Err(Error::ByteLimit);
    }
    let size = cursor.size()?;
    if size < 5 {
        return Err(Error::InvalidResponse);
    }
    let bytes = cursor.take(size - 4)?;
    if bytes.last() != Some(&0) {
        return Err(Error::InvalidResponse);
    }
    let mut fields = Cursor(&bytes[..bytes.len() - 1]);
    let mut result = Map::new();
    while !fields.0.is_empty() {
        *entries += 1;
        if *entries > 2048 {
            return Err(Error::ByteLimit);
        }
        let kind = fields.byte()?;
        let key = fields.cstring()?;
        if key.len() > 128 || key.chars().any(char::is_control) || result.contains_key(&key) {
            return Err(Error::InvalidResponse);
        }
        let value = match kind {
            1 => {
                let number = f64::from_le_bytes(
                    fields
                        .take(8)?
                        .try_into()
                        .map_err(|_| Error::InvalidResponse)?,
                );
                serde_json::Number::from_f64(number)
                    .map(Value::Number)
                    .ok_or(Error::InvalidResponse)?
            }
            2 | 14 => Value::String(fields.string()?),
            3 => Value::Object(document(&mut fields, depth + 1, entries)?),
            4 => {
                let values = document(&mut fields, depth + 1, entries)?;
                if values.len() > 128 {
                    return Err(Error::ByteLimit);
                }
                let mut array = Vec::new();
                for index in 0..values.len() {
                    array.push(
                        values
                            .get(&index.to_string())
                            .ok_or(Error::InvalidResponse)?
                            .clone(),
                    );
                }
                Value::Array(array)
            }
            5 => {
                let length = fields.size()?;
                let subtype = fields.byte()?;
                let binary = fields.take(length)?;
                let binary = if subtype == 2 {
                    if binary.len() < 4
                        || i32::from_le_bytes(
                            binary[..4].try_into().map_err(|_| Error::InvalidResponse)?,
                        ) != (length - 4) as i32
                    {
                        return Err(Error::InvalidResponse);
                    }
                    &binary[4..]
                } else {
                    binary
                };
                json!({"$binary":hex(binary),"subtype":subtype})
            }
            6 | 10 => Value::Null,
            7 => json!({"$oid":hex(fields.take(12)?)}),
            8 => Value::Bool(match fields.byte()? {
                0 => false,
                1 => true,
                _ => return Err(Error::InvalidResponse),
            }),
            9 => {
                json!({"$date":i64::from_le_bytes(fields.take(8)?.try_into().map_err(|_| Error::InvalidResponse)?)})
            }
            11 => json!({"$regex":fields.cstring()?,"options":fields.cstring()?}),
            12 => {
                fields.string()?;
                fields.take(12)?;
                Value::String("[database pointer discarded]".into())
            }
            13 => {
                fields.string()?;
                Value::String("[embedded code discarded]".into())
            }
            15 => {
                let total = fields.size()?;
                if total < 14 {
                    return Err(Error::InvalidResponse);
                }
                let mut scoped = Cursor(fields.take(total - 4)?);
                scoped.string()?;
                document(&mut scoped, depth + 1, entries)?;
                if !scoped.0.is_empty() {
                    return Err(Error::InvalidResponse);
                }
                Value::String("[embedded code and scope discarded]".into())
            }
            16 => json!(fields.int()?),
            17 => {
                json!({"$timestamp":u64::from_le_bytes(fields.take(8)?.try_into().map_err(|_| Error::InvalidResponse)?)})
            }
            18 => json!(i64::from_le_bytes(
                fields
                    .take(8)?
                    .try_into()
                    .map_err(|_| Error::InvalidResponse)?
            )),
            19 => json!({"$decimal128":hex(fields.take(16)?)}),
            127 => json!({"$maxKey":1}),
            255 => json!({"$minKey":1}),
            _ => return Err(Error::InvalidResponse),
        };
        result.insert(key, value);
    }
    Ok(result)
}
pub fn decode(bytes: &[u8]) -> Result<Value, Error> {
    if bytes.len() > 32768 {
        return Err(Error::ByteLimit);
    }
    let mut cursor = Cursor(bytes);
    let mut entries = 0;
    let value = document(&mut cursor, 0, &mut entries)?;
    if !cursor.0.is_empty() {
        return Err(Error::InvalidResponse);
    }
    Ok(Value::Object(value))
}
/// Command names must precede $db, independently of JSON map sorting.
pub fn command(name: &str, catalog: bool) -> Vec<u8> {
    let mut bytes = vec![0; 4];
    bytes.push(16);
    bytes.extend(name.as_bytes());
    bytes.push(0);
    bytes.extend(1_i32.to_le_bytes());
    if catalog {
        bytes.push(8);
        bytes.extend(b"nameOnly\0\0");
        bytes.push(8);
        bytes.extend(b"authorizedDatabases\0\x01");
    }
    bytes.push(2);
    bytes.extend(b"$db\0");
    bytes.extend(6_i32.to_le_bytes());
    bytes.extend(b"admin\0");
    bytes.push(0);
    let size = bytes.len() as i32;
    bytes[..4].copy_from_slice(&size.to_le_bytes());
    bytes
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn independent_bson_golden_values_and_complete_framing() {
        // {"ok":1,"version":"8.0"}; little-endian BSON, not a JSON serialization.
        let bytes = b"\x1e\0\0\0\x10ok\0\x01\0\0\0\x02version\0\x04\0\0\0\x38\x2e\x30\0\0";
        assert_eq!(decode(bytes).unwrap(), json!({"ok":1,"version":"8.0"}));
        for end in 0..bytes.len() {
            assert!(decode(&bytes[..end]).is_err());
        }
        let mut bad = bytes.to_vec();
        bad.extend([0]);
        assert!(decode(&bad).is_err());
        let command = command("buildInfo", false);
        assert_eq!(&command[4..15], b"\x10buildInfo\0");
        assert_eq!(
            decode(&command).unwrap(),
            json!({"buildInfo":1,"$db":"admin"})
        );
    }
    #[test]
    fn bson_rejects_duplicates_invalid_booleans_arrays_and_unknown_types() {
        for fields in [
            b"\x08x\0\x02".as_slice(),
            b"\x10x\0\x01\0\0\0\x10x\0\x02\0\0\0",
            b"\x42x\0",
        ] {
            let mut bytes = ((fields.len() + 5) as i32).to_le_bytes().to_vec();
            bytes.extend(fields);
            bytes.push(0);
            assert!(decode(&bytes).is_err());
        }
    }
}
