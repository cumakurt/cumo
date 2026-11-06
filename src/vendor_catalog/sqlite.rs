// SPDX-License-Identifier: AGPL-3.0-only
//! Bounded read-only SQLite table reader for operator-supplied vendor catalogs.
//!
//! Cumo carries no database dependency. This module admits only the subset an
//! import needs: a valid header, table b-trees, integer/text/real/blob records and
//! overflow chains. Indexes, virtual tables and write paths are rejected. Values
//! are never interpreted as SQL, so a supplied file cannot execute anything.

const HEADER: &[u8; 16] = b"SQLite format 3\0";
const MAX_PAGES: usize = 400_000;
const MAX_PAYLOAD: usize = 64 * 1024 * 1024;
const MAX_DEPTH: usize = 64;
const MAX_TEXT: usize = 1024 * 1024;

#[derive(Clone, Debug, PartialEq)]
pub enum Value {
    Null,
    Integer(i64),
    Real(f64),
    Text(String),
    Blob(Vec<u8>),
}

impl Value {
    pub fn integer(&self) -> Option<i64> {
        match self {
            Self::Integer(value) => Some(*value),
            _ => None,
        }
    }
    pub fn text(&self) -> Option<&str> {
        match self {
            Self::Text(value) => Some(value),
            _ => None,
        }
    }
}

#[derive(Debug)]
pub struct Table {
    pub name: String,
    pub columns: Vec<String>,
    root_page: u32,
}

#[derive(Debug)]
pub struct Database {
    bytes: Vec<u8>,
    page_size: usize,
    usable: usize,
    text_encoding: u32,
    pub tables: Vec<Table>,
}

fn u16be(bytes: &[u8], at: usize) -> Option<u16> {
    Some(u16::from_be_bytes(bytes.get(at..at + 2)?.try_into().ok()?))
}
fn u32be(bytes: &[u8], at: usize) -> Option<u32> {
    Some(u32::from_be_bytes(bytes.get(at..at + 4)?.try_into().ok()?))
}

/// Canonical SQLite varint: at most nine bytes, high bit continues.
fn varint(bytes: &[u8], at: &mut usize) -> Option<u64> {
    let mut value = 0u64;
    for index in 0..9 {
        let byte = *bytes.get(*at)?;
        *at += 1;
        if index == 8 {
            value = (value << 8) | u64::from(byte);
            return Some(value);
        }
        value = (value << 7) | u64::from(byte & 0x7f);
        if byte & 0x80 == 0 {
            return Some(value);
        }
    }
    None
}

/// Split `CREATE TABLE ... (a TEXT, b INT, ...)` into declared column names.
///
/// The file controls this text, so it is parsed strictly and only column names
/// outside nested parentheses and quoted identifiers are accepted.
fn declared_columns(sql: &str) -> Option<Vec<String>> {
    let start = sql.find('(')?;
    let body = &sql[start + 1..];
    let mut columns = Vec::new();
    let mut depth = 0usize;
    let mut current = String::new();
    let mut quote: Option<char> = None;
    for character in body.chars() {
        if let Some(active) = quote {
            current.push(character);
            if character == active {
                quote = None;
            }
            continue;
        }
        match character {
            '\'' | '"' | '`' | '[' => {
                quote = Some(if character == '[' { ']' } else { character });
                current.push(character);
            }
            '(' => {
                depth += 1;
                current.push(character);
            }
            ')' => {
                if depth == 0 {
                    break;
                }
                depth -= 1;
                current.push(character);
            }
            ',' if depth == 0 => {
                columns.push(std::mem::take(&mut current));
            }
            _ => current.push(character),
        }
    }
    if !current.trim().is_empty() {
        columns.push(current);
    }
    let mut names = Vec::new();
    for definition in columns {
        let definition = definition.trim();
        if definition.is_empty() {
            continue;
        }
        let upper = definition.to_ascii_uppercase();
        if ["CONSTRAINT", "PRIMARY", "UNIQUE", "CHECK", "FOREIGN"]
            .iter()
            .any(|prefix| upper.starts_with(prefix))
        {
            continue;
        }
        let name = definition
            .split_whitespace()
            .next()?
            .trim_matches(|character| matches!(character, '"' | '`' | '[' | ']'))
            .to_owned();
        if name.is_empty() || name.len() > 128 {
            return None;
        }
        names.push(name);
    }
    (!names.is_empty()).then_some(names)
}

impl Database {
    pub fn open(path: &std::path::Path) -> Result<Self, String> {
        let metadata = std::fs::metadata(path).map_err(|error| format!("Read catalog: {error}"))?;
        if metadata.len() < 512 || metadata.len() > 512 * 1024 * 1024 {
            return Err("Vendor catalog database size is unsupported".into());
        }
        let bytes = std::fs::read(path).map_err(|error| format!("Read catalog: {error}"))?;
        if bytes.get(..16) != Some(&HEADER[..]) {
            return Err("Vendor catalog is not a SQLite 3 database".into());
        }
        let raw_page_size = u16be(&bytes, 16).ok_or("Truncated SQLite header")?;
        let page_size = if raw_page_size == 1 {
            65536
        } else {
            usize::from(raw_page_size)
        };
        if !(512..=65536).contains(&page_size) || !page_size.is_power_of_two() {
            return Err("Vendor catalog page size is unsupported".into());
        }
        let reserved = usize::from(*bytes.get(20).ok_or("Truncated SQLite header")?);
        let usable = page_size
            .checked_sub(reserved)
            .filter(|usable| *usable >= 480)
            .ok_or("Vendor catalog reserved space is unsupported")?;
        let text_encoding = u32be(&bytes, 56).ok_or("Truncated SQLite header")?;
        if !matches!(text_encoding, 1..=3) {
            return Err("Vendor catalog text encoding is unsupported".into());
        }
        if u32be(&bytes, 44).unwrap_or(4) != 4 {
            return Err("Vendor catalog schema format is unsupported".into());
        }
        let mut database = Self {
            bytes,
            page_size,
            usable,
            text_encoding,
            tables: Vec::new(),
        };
        database.load_schema()?;
        Ok(database)
    }

    fn page_count(&self) -> usize {
        u32be(&self.bytes, 28)
            .map(|pages| pages as usize)
            .unwrap_or(0)
    }

    fn page(&self, number: u32) -> Result<&[u8], String> {
        if number == 0 {
            return Err("Invalid zero page reference".into());
        }
        let index = (number as usize)
            .checked_sub(1)
            .ok_or("Invalid page reference")?;
        let start = index
            .checked_mul(self.page_size)
            .ok_or("Invalid page reference")?;
        let end = start
            .checked_add(self.page_size)
            .filter(|end| *end <= self.bytes.len())
            .ok_or("Page reference exceeds the vendor catalog")?;
        Ok(&self.bytes[start..end])
    }

    fn load_schema(&mut self) -> Result<(), String> {
        let mut tables = Vec::new();
        let mut rows = Vec::new();
        self.scan_page(1, &mut rows, 0, &mut 0)?;
        for row in rows {
            // sqlite_master: type, name, tbl_name, rootpage, sql
            let (Some(kind), Some(name), Some(root)) = (
                row.first().and_then(Value::text),
                row.get(1).and_then(Value::text),
                row.get(3).and_then(Value::integer),
            ) else {
                continue;
            };
            if kind != "table" || name.starts_with("sqlite_") {
                continue;
            }
            let sql = row.get(4).and_then(Value::text).unwrap_or_default();
            let columns = declared_columns(sql).ok_or_else(|| {
                format!("Vendor catalog table {name} has an unsupported declaration")
            })?;
            tables.push(Table {
                name: name.to_owned(),
                columns,
                root_page: u32::try_from(root).map_err(|_| "Invalid table root page")?,
            });
        }
        if tables.is_empty() {
            return Err("Vendor catalog has no readable tables".into());
        }
        self.tables = tables;
        Ok(())
    }

    pub fn table(&self, name: &str) -> Option<&Table> {
        self.tables
            .iter()
            .find(|table| table.name.eq_ignore_ascii_case(name))
    }

    /// Read every row of one table. Row order is the on-disk b-tree order.
    pub fn rows(&self, table: &Table) -> Result<Vec<Vec<Value>>, String> {
        if table.root_page as usize > self.page_count().max(1) {
            return Err(format!("Vendor catalog table {} has no pages", table.name));
        }
        let mut rows = Vec::new();
        let mut visited = 0usize;
        self.scan_page(table.root_page, &mut rows, 0, &mut visited)?;
        Ok(rows)
    }

    fn scan_page(
        &self,
        number: u32,
        rows: &mut Vec<Vec<Value>>,
        depth: usize,
        visited: &mut usize,
    ) -> Result<(), String> {
        if depth > MAX_DEPTH {
            return Err("Vendor catalog b-tree nesting is unsupported".into());
        }
        *visited += 1;
        if *visited > MAX_PAGES {
            return Err("Vendor catalog exceeds its page budget".into());
        }
        let page = self.page(number)?;
        let header = if number == 1 { 100 } else { 0 };
        let kind = *page.get(header).ok_or("Truncated b-tree page header")?;

        let cells = usize::from(u16be(page, header + 3).ok_or("Truncated b-tree page header")?);
        let content_start = usize::from(u16be(page, header + 5).ok_or("Truncated page header")?);
        if content_start > self.usable || cells > self.usable {
            return Err("Invalid b-tree page header".into());
        }
        let pointer_base = header
            + if kind == 0x05 {
                12
            } else if kind == 0x0d {
                8
            } else {
                return Err("Vendor catalog uses an unsupported page kind".into());
            };
        for index in 0..cells {
            let pointer = pointer_base
                .checked_add(index * 2)
                .and_then(|at| u16be(page, at))
                .map(usize::from)
                .ok_or("Truncated b-tree cell pointer")?;
            if pointer >= self.usable {
                return Err("Invalid b-tree cell pointer".into());
            }
            match kind {
                0x05 => {
                    let child = u32be(page, pointer).ok_or("Truncated interior cell")?;
                    self.scan_page(child, rows, depth + 1, visited)?;
                }
                0x0d => {
                    let mut at = pointer;
                    let payload_len =
                        usize::try_from(varint(page, &mut at).ok_or("Truncated cell")?)
                            .map_err(|_| "Invalid cell payload length")?;
                    let _rowid = varint(page, &mut at).ok_or("Truncated cell")?;
                    if payload_len > MAX_PAYLOAD {
                        return Err("Vendor catalog row exceeds its payload budget".into());
                    }
                    let payload = self.payload(page, at, payload_len)?;
                    rows.push(self.record(&payload)?);
                }
                _ => return Err("Vendor catalog uses an unsupported cell kind".into()),
            }
        }
        if kind == 0x05 {
            // The right-most child pointer is not part of the cell array.
            let child = u32be(page, header + 8).ok_or("Truncated right-most child")?;
            self.scan_page(child, rows, depth + 1, visited)?;
        }
        Ok(())
    }

    fn payload(&self, page: &[u8], at: usize, length: usize) -> Result<Vec<u8>, String> {
        let max_local = self.usable.saturating_sub(35);
        let min_local = ((self.usable.saturating_sub(12)) * 32 / 255).saturating_sub(23);
        let local = if length <= max_local {
            length
        } else {
            let candidate = min_local + (length - min_local) % (self.usable - 4);
            if candidate > max_local {
                min_local
            } else {
                candidate
            }
        };
        let end = at.checked_add(local).ok_or("Invalid cell offset")?;
        let mut payload = page
            .get(at..end)
            .ok_or("Vendor catalog cell exceeds its page")?
            .to_vec();
        if local == length {
            return Ok(payload);
        }
        let mut overflow = u32be(page, end).ok_or("Truncated overflow pointer")?;
        let mut followed = 0usize;
        while payload.len() < length {
            if overflow == 0 || followed > MAX_PAGES {
                return Err("Vendor catalog overflow chain is invalid".into());
            }
            followed += 1;
            let next = self.page(overflow)?;
            overflow = u32be(next, 0).ok_or("Truncated overflow page")?;
            let take = (length - payload.len()).min(self.usable - 4);
            payload.extend_from_slice(
                next.get(4..4 + take)
                    .ok_or("Vendor catalog overflow page is truncated")?,
            );
        }
        Ok(payload)
    }

    fn variable_integer(bytes: &[u8]) -> i64 {
        let mut value: i64 = 0;
        for byte in bytes {
            value = (value << 8) | i64::from(*byte);
        }
        // Big-endian two's complement narrower than eight bytes is sign-extended.
        if bytes.len() < 8 && bytes.first().is_some_and(|byte| byte & 0x80 != 0) {
            value |= -1i64 << (bytes.len() * 8);
        }
        value
    }

    fn text(&self, bytes: &[u8]) -> Option<String> {
        if bytes.len() > MAX_TEXT {
            return None;
        }
        match self.text_encoding {
            1 => String::from_utf8(bytes.to_vec()).ok(),
            2 => {
                if !bytes.len().is_multiple_of(2) {
                    return None;
                }
                let units = bytes
                    .chunks_exact(2)
                    .map(|pair| u16::from_be_bytes([pair[0], pair[1]]));
                char::decode_utf16(units)
                    .collect::<Result<String, _>>()
                    .ok()
            }
            _ => {
                if !bytes.len().is_multiple_of(4) {
                    return None;
                }
                let units = bytes
                    .chunks_exact(4)
                    .map(|quad| u32::from_be_bytes([quad[0], quad[1], quad[2], quad[3]]));
                units.map(char::from_u32).collect::<Option<String>>()
            }
        }
    }

    fn record(&self, payload: &[u8]) -> Result<Vec<Value>, String> {
        let mut at = 0usize;
        let header_len = usize::try_from(varint(payload, &mut at).ok_or("Truncated record")?)
            .map_err(|_| "Invalid record header")?;
        if header_len < at || header_len > payload.len() || header_len > 65536 {
            return Err("Invalid record header length".into());
        }
        let mut serial_types = Vec::new();
        while at < header_len {
            serial_types.push(varint(payload, &mut at).ok_or("Truncated record header")?);
            if serial_types.len() > 4096 {
                return Err("Record has too many columns".into());
            }
        }
        let mut body = header_len;
        let mut values = Vec::with_capacity(serial_types.len());
        for serial in serial_types {
            let (value, size) = match serial {
                0 => (Value::Null, 0),
                1..=6 => {
                    let size = [1usize, 2, 3, 4, 6, 8][(serial - 1) as usize];
                    let bytes = payload
                        .get(body..body + size)
                        .ok_or("Truncated record integer")?;
                    (Value::Integer(Self::variable_integer(bytes)), size)
                }
                7 => {
                    let bytes: [u8; 8] = payload
                        .get(body..body + 8)
                        .ok_or("Truncated record real")?
                        .try_into()
                        .map_err(|_| "Truncated record real")?;
                    (Value::Real(f64::from_bits(u64::from_be_bytes(bytes))), 8)
                }
                8 => (Value::Integer(0), 0),
                9 => (Value::Integer(1), 0),
                10 | 11 => return Err("Record uses a reserved serial type".into()),
                12.. => {
                    let length = if serial % 2 == 0 {
                        ((serial - 12) / 2) as usize
                    } else {
                        ((serial - 13) / 2) as usize
                    };
                    if length > MAX_TEXT {
                        return Err("Record value exceeds its size budget".into());
                    }
                    let bytes = payload
                        .get(body..body + length)
                        .ok_or("Truncated record value")?;
                    let value = if serial % 2 == 0 {
                        Value::Blob(bytes.to_vec())
                    } else {
                        Value::Text(
                            self.text(bytes)
                                .ok_or("Record text is not valid for its encoding")?,
                        )
                    };
                    (value, length)
                }
            };
            body += size;
            values.push(value);
        }
        Ok(values)
    }
}

/// Column index by name, case-insensitive.
pub fn column(table: &Table, name: &str) -> Option<usize> {
    table
        .columns
        .iter()
        .position(|column| column.eq_ignore_ascii_case(name))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fixture() -> Vec<u8> {
        // One 512-byte page holding sqlite_master is not enough for a usable
        // table, so the fixture builds three pages: page 1 schema, pages 2-3 data.
        let mut bytes = vec![0u8; 512 * 3];
        bytes[..16].copy_from_slice(HEADER);
        bytes[16..18].copy_from_slice(&512u16.to_be_bytes());
        bytes[20] = 0;
        bytes[28..32].copy_from_slice(&3u32.to_be_bytes());
        bytes[44..48].copy_from_slice(&4u32.to_be_bytes());
        bytes[56..60].copy_from_slice(&1u32.to_be_bytes());
        bytes
    }

    #[test]
    fn declared_columns_skips_constraints_and_nested_parentheses() {
        let columns = declared_columns(
            "CREATE TABLE \"Versions\" (\"VersionId\" INTEGER NOT NULL CONSTRAINT PK PRIMARY KEY AUTOINCREMENT, \"ID\" int(11) NOT NULL, \"Name\" VARCHAR(29) NULL)",
        )
        .unwrap();
        assert_eq!(columns, vec!["VersionId", "ID", "Name"]);
    }

    #[test]
    fn varint_reads_single_and_multibyte_values() {
        let mut at = 0;
        assert_eq!(varint(&[0x7f], &mut at), Some(127));
        let mut at = 0;
        assert_eq!(varint(&[0x81, 0x00], &mut at), Some(128));
        let mut at = 1;
        assert_eq!(varint(&[0x00, 0x00], &mut at), Some(0));
    }

    #[test]
    fn non_sqlite_and_oversized_headers_are_rejected() {
        let directory = std::env::temp_dir().join(format!(
            "cumo-sqlite-{}-{}",
            std::process::id(),
            crate::store::now()
        ));
        std::fs::create_dir_all(&directory).unwrap();
        let plain = directory.join("plain.db");
        std::fs::write(&plain, vec![b'x'; 4096]).unwrap();
        assert!(Database::open(&plain).is_err());
        let truncated = directory.join("truncated.db");
        std::fs::write(&truncated, &fixture()[..256]).unwrap();
        assert!(Database::open(&truncated).is_err());
        let _ = std::fs::remove_dir_all(directory);
    }
}
