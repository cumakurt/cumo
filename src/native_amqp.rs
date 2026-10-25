// SPDX-License-Identifier: AGPL-3.0-only
//! AMQP 0-9-1 server inventory stops before the authentication response.
use crate::{
    native_wire::{Endpoint, Error, Session},
    protocol_checks::ResultRow,
};
use std::{
    collections::{BTreeMap, BTreeSet},
    time::Duration,
};

struct Cursor<'a>(&'a [u8]);
impl<'a> Cursor<'a> {
    fn take(&mut self, length: usize) -> Result<&'a [u8], Error> {
        let value = self.0.get(..length).ok_or(Error::InvalidResponse)?;
        self.0 = &self.0[length..];
        Ok(value)
    }
    fn byte(&mut self) -> Result<u8, Error> {
        Ok(self.take(1)?[0])
    }
    fn long(&mut self) -> Result<&'a [u8], Error> {
        let length = u32::from_be_bytes(
            self.take(4)?
                .try_into()
                .map_err(|_| Error::InvalidResponse)?,
        ) as usize;
        if length > 32768 {
            return Err(Error::ByteLimit);
        }
        self.take(length)
    }
}
fn text(bytes: &[u8]) -> Result<String, Error> {
    if bytes.len() > 512 {
        return Err(Error::ByteLimit);
    }
    let value = std::str::from_utf8(bytes).map_err(|_| Error::InvalidResponse)?;
    if value.chars().any(char::is_control) {
        return Err(Error::InvalidResponse);
    }
    Ok(value.into())
}
fn table(
    cursor: &mut Cursor<'_>,
    path: &str,
    depth: usize,
    output: &mut Vec<String>,
) -> Result<(), Error> {
    if depth > 4 {
        return Err(Error::ByteLimit);
    }
    let mut fields = Cursor(cursor.long()?);
    let mut keys = BTreeSet::new();
    while !fields.0.is_empty() {
        let length = usize::from(fields.byte()?);
        let key = text(fields.take(length)?)?;
        if key.is_empty() || !keys.insert(key.clone()) || keys.len() > 128 {
            return Err(Error::InvalidResponse);
        }
        let path = if path.is_empty() {
            key
        } else {
            format!("{path}.{key}")
        };
        value(&mut fields, &path, depth, output)?;
    }
    Ok(())
}
fn value(
    cursor: &mut Cursor<'_>,
    path: &str,
    depth: usize,
    output: &mut Vec<String>,
) -> Result<(), Error> {
    if depth > 4 || path.len() > 128 || output.len() >= 128 {
        return Err(Error::ByteLimit);
    }
    macro_rules! number {
        ($ty:ty, $size:expr) => {
            <$ty>::from_be_bytes(
                cursor
                    .take($size)?
                    .try_into()
                    .map_err(|_| Error::InvalidResponse)?,
            )
            .to_string()
        };
    }
    let result = match cursor.byte()? {
        b't' => match cursor.byte()? {
            0 => "false".into(),
            1 => "true".into(),
            _ => return Err(Error::InvalidResponse),
        },
        b'b' => number!(i8, 1),
        b'B' => number!(u8, 1),
        b'U' | b's' => number!(i16, 2),
        b'u' => number!(u16, 2),
        b'I' => number!(i32, 4),
        b'i' => number!(u32, 4),
        b'L' | b'l' => number!(i64, 8),
        b'T' => number!(u64, 8),
        b'f' => number!(f32, 4),
        b'd' => number!(f64, 8),
        b'D' => {
            let scale = cursor.byte()?;
            format!("{}e-{scale}", number!(i32, 4))
        }
        b'S' => text(cursor.long()?)?,
        b'x' => {
            let bytes = cursor.long()?;
            if bytes.len() > 128 {
                return Err(Error::ByteLimit);
            }
            bytes.iter().map(|byte| format!("{byte:02x}")).collect()
        }
        b'V' => "null".into(),
        b'F' => {
            table(cursor, path, depth + 1, output)?;
            return Ok(());
        }
        b'A' => {
            let mut array = Cursor(cursor.long()?);
            let mut index = 0;
            while !array.0.is_empty() {
                if index >= 128 {
                    return Err(Error::ByteLimit);
                }
                value(&mut array, &format!("{path}[{index}]"), depth + 1, output)?;
                index += 1;
            }
            return Ok(());
        }
        _ => return Err(Error::InvalidResponse),
    };
    let rendered = format!("{path} = {result}");
    if rendered.len() > 512 {
        return Err(Error::ByteLimit);
    }
    output.push(rendered);
    Ok(())
}
fn properties(payload: &[u8]) -> Result<BTreeMap<String, Vec<String>>, Error> {
    let mut cursor = Cursor(payload);
    if cursor.take(6)? != [0, 10, 0, 10, 0, 9] {
        return Err(Error::InvalidResponse);
    }
    let mut fields = Vec::new();
    table(&mut cursor, "", 0, &mut fields)?;
    let mechanisms = text(cursor.long()?)?;
    let locales = text(cursor.long()?)?;
    if mechanisms.is_empty() || locales.is_empty() || !cursor.0.is_empty() {
        return Err(Error::InvalidResponse);
    }
    Ok(BTreeMap::from([
        ("Protocol".into(), vec!["AMQP 0-9-1".into()]),
        ("Server properties".into(), fields),
        ("Authentication mechanisms".into(), vec![mechanisms]),
        ("Locales".into(), vec![locales]),
    ]))
}
pub fn run(
    endpoint: Endpoint<'_>,
    timeout: Duration,
    active: &mut dyn FnMut() -> bool,
) -> Result<ResultRow, Error> {
    let mut session = Session::connect(endpoint, crate::native_wire::deadline(timeout), active)?;
    session.send(b"AMQP\0\0\x09\x01")?;
    let header = session.exact(7)?;
    if header[..3] != [1, 0, 0] {
        return Err(Error::InvalidResponse);
    }
    let size =
        u32::from_be_bytes(header[3..].try_into().map_err(|_| Error::InvalidResponse)?) as usize;
    if !(14..=32768).contains(&size) {
        return Err(Error::ByteLimit);
    }
    let payload = session.exact(size)?;
    if session.exact(1)? != [0xce] {
        return Err(Error::InvalidResponse);
    }
    Ok(ResultRow {
        id: "native-amqp-info".into(), title: "AMQP server properties".into(),
        status: "observed".into(), severity: "info".into(),
        evidence: "Validated a complete AMQP 0-9-1 Connection.Start frame and typed server properties; no Start-Ok, credentials, virtual-host access or messaging operation was sent".into(),
        recommendation: "Review advertised authentication mechanisms and exposed server metadata; authorization and transport trust require separate assessment".into(),
        details: properties(&payload)?,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    fn long(bytes: &[u8], output: &mut Vec<u8>) {
        output.extend((bytes.len() as u32).to_be_bytes());
        output.extend(bytes);
    }
    fn fixture() -> Vec<u8> {
        let mut payload = vec![0, 10, 0, 10, 0, 9];
        let mut fields = vec![7];
        fields.extend(b"productS");
        long(b"RabbitMQ", &mut fields);
        fields.push(12);
        fields.extend(b"capabilitiesF");
        let mut nested = vec![18];
        nested.extend(b"publisher_confirmst\x01");
        long(&nested, &mut fields);
        long(&fields, &mut payload);
        long(b"PLAIN AMQPLAIN", &mut payload);
        long(b"en_US", &mut payload);
        payload
    }
    #[test]
    fn typed_server_properties_require_complete_bounded_payloads() {
        let payload = fixture();
        let details = properties(&payload).unwrap();
        assert!(
            details["Server properties"].contains(&"capabilities.publisher_confirms = true".into())
        );
        assert_eq!(details["Authentication mechanisms"], ["PLAIN AMQPLAIN"]);
        for length in 0..payload.len() {
            assert!(properties(&payload[..length]).is_err());
        }
        let mut bad = payload.clone();
        bad[6..10].copy_from_slice(&u32::MAX.to_be_bytes());
        assert!(properties(&bad).is_err());
        let mut trailing = payload;
        trailing.push(0);
        assert!(properties(&trailing).is_err());
    }
    #[test]
    fn typed_numeric_binary_and_array_values_have_bounded_rendering() {
        let mut output = Vec::new();
        let mut array = vec![b'I'];
        array.extend((-42_i32).to_be_bytes());
        array.extend(b"t\x01V");
        let mut encoded = vec![b'A'];
        long(&array, &mut encoded);
        value(&mut Cursor(&encoded), "types", 0, &mut output).unwrap();
        assert_eq!(
            output,
            ["types[0] = -42", "types[1] = true", "types[2] = null"]
        );
        let mut decimal = vec![b'D', 2];
        decimal.extend(123_i32.to_be_bytes());
        value(&mut Cursor(&decimal), "decimal", 0, &mut output).unwrap();
        assert_eq!(output.last().unwrap(), "decimal = 123e-2");
        let mut binary = vec![b'x'];
        long(&[0, 255], &mut binary);
        value(&mut Cursor(&binary), "binary", 0, &mut output).unwrap();
        assert_eq!(output.last().unwrap(), "binary = 00ff");
        let mut excessive = vec![b'S'];
        long(&[b'x'; 513], &mut excessive);
        assert!(value(&mut Cursor(&excessive), "oversized", 0, &mut output).is_err());
    }
    #[test]
    fn invalid_field_types_duplicates_and_nesting_are_rejected() {
        for fields in [b"\x01a?".as_slice(), b"\x01at\x02", b"\x01at\x01\x01at\x00"] {
            let mut bytes = Vec::new();
            long(fields, &mut bytes);
            assert!(table(&mut Cursor(&bytes), "", 0, &mut vec![]).is_err());
        }
        let mut bytes = vec![0, 0, 0, 0];
        for _ in 0..6 {
            let mut fields = b"\x01aF".to_vec();
            fields.extend(bytes);
            bytes = Vec::new();
            long(&fields, &mut bytes);
        }
        assert!(table(&mut Cursor(&bytes), "", 0, &mut vec![]).is_err());
    }
    #[test]
    fn loopback_stops_before_authentication_and_checks_frame_terminator() {
        use std::io::{Read, Write};
        for end in [0xce, 0] {
            let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
            let address = listener.local_addr().unwrap();
            let server = std::thread::spawn(move || {
                let (mut socket, _) = listener.accept().unwrap();
                socket
                    .set_read_timeout(Some(Duration::from_secs(2)))
                    .unwrap();
                let mut header = [0; 8];
                socket.read_exact(&mut header).unwrap();
                assert_eq!(&header, b"AMQP\0\0\x09\x01");
                let payload = fixture();
                let mut frame = vec![1, 0, 0];
                frame.extend((payload.len() as u32).to_be_bytes());
                frame.extend(payload);
                frame.push(end);
                socket.write_all(&frame).unwrap();
                assert_eq!(socket.read(&mut [0]).unwrap(), 0);
            });
            let rows = crate::native_inventory::run(
                Endpoint {
                    address,
                    host: "localhost",
                    interface: "",
                    tls: false,
                },
                "AMQP",
                Duration::from_millis(500),
                || true,
            );
            server.join().unwrap();
            assert!(crate::protocol_checks::validate(&rows));
            assert_eq!(
                rows[0].status,
                if end == 0xce {
                    "observed"
                } else {
                    "not_assessed"
                }
            );
        }
    }
}
