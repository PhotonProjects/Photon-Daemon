//! Streaming helpers bridging blocking archive code and async I/O.
//!
//! Archive code (tar, gzip...) is synchronous and runs on the blocking pool.
//! These adapters connect it to async bodies through bounded channels, so a
//! slow peer slows the archiver down instead of filling memory.

use std::io::{self, Read, Write};

use bytes::{Bytes, BytesMut};
use sha1::Digest;
use tokio::sync::mpsc;

/// Size of the chunks handed to the channel.
const CHUNK: usize = 128 * 1024;

/// Blocking writer forwarding data to an async channel in 128 KiB chunks.
/// Must be used from a blocking thread (`spawn_blocking`).
///
/// Data is sent when the buffer reaches `CHUNK` or on `flush`: dropping the
/// writer without `flush` loses the buffered tail. Dropping it closes the
/// channel, which ends the stream normally.
pub struct ChannelWriter {
    tx: mpsc::Sender<Result<Bytes, io::Error>>,
    buf: BytesMut,
}

impl ChannelWriter {
    pub fn new(tx: mpsc::Sender<Result<Bytes, io::Error>>) -> Self {
        Self { tx, buf: BytesMut::with_capacity(CHUNK) }
    }

    /// Waits while the channel is full (back pressure). Fails with `BrokenPipe`
    /// once the receiver is gone (e.g. the peer disconnected), which aborts
    /// the archiver.
    fn send(&mut self) -> io::Result<()> {
        if self.buf.is_empty() {
            return Ok(());
        }
        let chunk = self.buf.split().freeze();
        self.tx.blocking_send(Ok(chunk)).map_err(|_| io::Error::new(io::ErrorKind::BrokenPipe, "receiver closed"))
    }

    /// Sends an error to the receiver (aborting the HTTP body). Buffered data
    /// is discarded.
    pub fn fail(self, e: io::Error) {
        let _ = self.tx.blocking_send(Err(e));
    }
}

impl Write for ChannelWriter {
    fn write(&mut self, data: &[u8]) -> io::Result<usize> {
        self.buf.extend_from_slice(data);
        if self.buf.len() >= CHUNK {
            self.send()?;
        }
        Ok(data.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        self.send()
    }
}

/// Blocking reader consuming chunks from an async channel.
/// Must be used from a blocking thread (`spawn_blocking`).
///
/// Once every sender is dropped the reader returns EOF, even if the producer
/// stopped because of an error: the consumer must detect truncation itself
/// (gzip trailer, checksum).
pub struct ChannelReader {
    rx: mpsc::Receiver<Bytes>,
    current: Bytes,
}

impl ChannelReader {
    pub fn new(rx: mpsc::Receiver<Bytes>) -> Self {
        Self { rx, current: Bytes::new() }
    }
}

impl Read for ChannelReader {
    fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
        while self.current.is_empty() {
            match self.rx.blocking_recv() {
                Some(b) => self.current = b,
                None => return Ok(0),
            }
        }
        let n = out.len().min(self.current.len());
        out[..n].copy_from_slice(&self.current[..n]);
        let _ = self.current.split_to(n);
        Ok(n)
    }
}

/// Writer computing a digest of everything written through it.
///
/// Only the bytes the inner writer accepted are hashed and counted, so short
/// writes keep the digest consistent with the output.
pub struct HashingWriter<W, D> {
    inner: W,
    hasher: D,
    written: u64,
}

impl<W: Write, D: Digest> HashingWriter<W, D> {
    pub fn new(inner: W) -> Self {
        Self { inner, hasher: D::new(), written: 0 }
    }

    /// Returns the inner writer, the hex digest and the byte count.
    pub fn finish(self) -> (W, String, u64) {
        (self.inner, hex::encode(self.hasher.finalize()), self.written)
    }
}

impl<W: Write, D: Digest> Write for HashingWriter<W, D> {
    fn write(&mut self, data: &[u8]) -> io::Result<usize> {
        let n = self.inner.write(data)?;
        self.hasher.update(&data[..n]);
        self.written += n as u64;
        Ok(n)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.inner.flush()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hashing_writer() {
        let mut w: HashingWriter<Vec<u8>, sha2::Sha256> = HashingWriter::new(Vec::new());
        w.write_all(b"abc").unwrap();
        let (inner, sum, n) = w.finish();
        assert_eq!(inner, b"abc");
        assert_eq!(n, 3);
        assert_eq!(sum, "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn channel_roundtrip() {
        let (tx, mut rx) = mpsc::channel(4);
        let h = tokio::task::spawn_blocking(move || {
            let mut w = ChannelWriter::new(tx);
            w.write_all(&vec![7u8; 300_000]).unwrap();
            w.flush().unwrap();
        });
        let mut total = 0;
        while let Some(Ok(b)) = rx.recv().await {
            total += b.len();
        }
        h.await.unwrap();
        assert_eq!(total, 300_000);
    }
}
