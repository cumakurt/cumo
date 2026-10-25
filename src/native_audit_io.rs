// SPDX-License-Identifier: AGPL-3.0-only
//! Cooperative bounded I/O shared by fresh authenticated metadata protocols.
use crate::native_wire::Error;
use std::{
    io::{Read, Write},
    net::TcpStream,
    time::{Duration, Instant},
};
pub struct Stream<'a, S> {
    io: &'a mut S,
    control: &'a TcpStream,
    deadline: Instant,
    active: &'a mut dyn FnMut() -> bool,
}
impl<'a, S: Read + Write> Stream<'a, S> {
    pub fn new(
        io: &'a mut S,
        control: &'a TcpStream,
        deadline: Instant,
        active: &'a mut dyn FnMut() -> bool,
    ) -> Self {
        Self {
            io,
            control,
            deadline,
            active,
        }
    }
    fn tick(&mut self) -> Result<(), Error> {
        if !(self.active)() {
            return Err(Error::Cancelled);
        }
        let remaining = self
            .deadline
            .checked_duration_since(Instant::now())
            .filter(|d| !d.is_zero())
            .ok_or(Error::Deadline)?;
        let timeout = Some(remaining.min(Duration::from_millis(50)));
        self.control
            .set_read_timeout(timeout)
            .map_err(|_| Error::Connection)?;
        self.control
            .set_write_timeout(timeout)
            .map_err(|_| Error::Connection)
    }
    pub fn exact(&mut self, bytes: &mut [u8]) -> Result<(), Error> {
        let mut at = 0;
        while at < bytes.len() {
            self.tick()?;
            match self.io.read(&mut bytes[at..]) {
                Ok(0) => return Err(Error::InvalidResponse),
                Ok(n) => at += n,
                Err(e) if retry(&e) => {}
                Err(_) => return Err(Error::Connection),
            }
        }
        Ok(())
    }
    pub fn send(&mut self, bytes: &[u8]) -> Result<(), Error> {
        let mut at = 0;
        while at < bytes.len() {
            self.tick()?;
            match self.io.write(&bytes[at..]) {
                Ok(0) => return Err(Error::Connection),
                Ok(n) => at += n,
                Err(e) if retry(&e) => {}
                Err(_) => return Err(Error::Connection),
            }
        }
        Ok(())
    }
}
fn retry(error: &std::io::Error) -> bool {
    matches!(
        error.kind(),
        std::io::ErrorKind::TimedOut
            | std::io::ErrorKind::WouldBlock
            | std::io::ErrorKind::Interrupted
    )
}
#[cfg(test)]
mod tests {
    use super::*;
    struct Fragmented {
        read: usize,
        write: usize,
        received: Vec<u8>,
    }
    impl Read for Fragmented {
        fn read(&mut self, bytes: &mut [u8]) -> std::io::Result<usize> {
            self.read += 1;
            if self.read == 2 {
                return Err(std::io::ErrorKind::WouldBlock.into());
            }
            bytes[0] = if self.read == 1 { 1 } else { 2 };
            Ok(1)
        }
    }
    impl Write for Fragmented {
        fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
            self.write += 1;
            if self.write == 2 {
                return Err(std::io::ErrorKind::Interrupted.into());
            }
            self.received.push(bytes[0]);
            Ok(1)
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }
    #[test]
    fn partial_transfers_preserve_offsets_across_retryable_interruptions_without_duplicate_writes()
    {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let control = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        let (_peer, _) = listener.accept().unwrap();
        let mut io = Fragmented {
            read: 0,
            write: 0,
            received: vec![],
        };
        let mut active = || true;
        let mut channel = Stream::new(
            &mut io,
            &control,
            Instant::now() + Duration::from_secs(1),
            &mut active,
        );
        let mut value = [0; 2];
        channel.exact(&mut value).unwrap();
        channel.send(&[3, 4]).unwrap();
        assert_eq!(value, [1, 2]);
        assert_eq!(io.received, [3, 4]);
    }
    #[test]
    fn cancellation_and_expired_absolute_deadlines_never_touch_protocol_io() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let control = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        let (_peer, _) = listener.accept().unwrap();
        let mut io = Fragmented {
            read: 0,
            write: 0,
            received: vec![],
        };
        assert!(
            Stream::new(
                &mut io,
                &control,
                Instant::now() + Duration::from_secs(1),
                &mut || false
            )
            .send(&[1])
            .is_err()
        );
        assert!(
            Stream::new(
                &mut io,
                &control,
                Instant::now() - Duration::from_secs(1),
                &mut || true
            )
            .exact(&mut [0; 1])
            .is_err()
        );
        assert_eq!((io.read, io.write), (0, 0));
    }
}
