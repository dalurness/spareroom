//! One upload per authenticated connection. Drop the stream on every error.
//! Only call with an exact authorized claim. Verify the reply before counting it.
use std::io::{self, Read, Write};

const REQUEST: &[u8; 4] = b"SRU1";
const READY: u8 = 1;
const STORED: u8 = 2;
const MAX: u64 = 4 * 1024 * 1024 + 32;

fn invalid() -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, "invalid upload frame")
}

struct Body<'a, S> {
    stream: &'a mut S,
    ready: bool,
}

impl<S: Read + Write> Read for Body<'_, S> {
    fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
        if !self.ready {
            self.stream.write_all(&[READY])?;
            self.stream.flush()?;
            self.ready = true;
        }
        self.stream.read(out)
    }
}

/// A receiver that replays a verified receipt never polls the reader, so the
/// remote sender does not retransmit a completed object or block on a write.
pub fn accept(
    stream: &mut (impl Read + Write),
    expected: &[u8; 122],
    size: u64,
    install: impl FnOnce(&mut dyn Read) -> io::Result<[u8; 186]>,
) -> io::Result<()> {
    let mut request = [0; 126];
    stream.read_exact(&mut request)?;
    if request[..4] != *REQUEST || request[4..] != *expected || !(1..=MAX).contains(&size) {
        return Err(invalid());
    }
    let mut body = Body {
        stream,
        ready: false,
    }
    .take(size);
    let signed = install(&mut body)?;
    if body.get_ref().ready && body.limit() != 0 {
        return Err(invalid());
    }
    stream.write_all(&[STORED])?;
    stream.write_all(&signed)?;
    stream.flush()
}

pub fn send(
    stream: &mut (impl Read + Write),
    claim: &[u8; 122],
    size: u64,
    source: impl Read,
) -> io::Result<[u8; 186]> {
    if !(1..=MAX).contains(&size) {
        return Err(invalid());
    }
    stream.write_all(REQUEST)?;
    stream.write_all(claim)?;
    stream.flush()?;
    let mut status = [0];
    stream.read_exact(&mut status)?;
    if status == [READY] {
        if io::copy(&mut source.take(size), stream)? != size {
            return Err(invalid());
        }
        stream.flush()?;
        stream.read_exact(&mut status)?;
    }
    if status != [STORED] {
        return Err(invalid());
    }
    let mut receipt = [0; 186];
    stream.read_exact(&mut receipt)?;
    Ok(receipt)
}

#[cfg(test)]
mod tests;
