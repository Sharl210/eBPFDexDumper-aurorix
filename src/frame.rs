//! File-descriptor event channel shared between the UI process and the
//! privileged runner.
//!
//! The runner runs as root, so it cannot write into the app process's memory
//! space; it writes length-prefixed JSON frames into an inherited pipe instead.
//! This keeps the JSONL protocol out of `stdout` — a stray `println!` from the
//! core cannot corrupt the event stream, and diagnostics keep their own channel.
//!
//! Frame layout, all little-endian:
//! ```text
//! u32 payload_len | payload bytes
//! ```
//! A zero length marks an orderly end of stream.

use std::io::{Read, Write};

/// Upper bound for one frame; the JSONL event limit is 1 MiB, and a frame larger
/// than this is treated as a protocol violation rather than buffered.
pub const MAX_FRAME_BYTES: u32 = 1024 * 1024;

/// Writes one frame. Returns an error when the payload exceeds [`MAX_FRAME_BYTES`].
pub fn write_frame(writer: &mut impl Write, payload: &[u8]) -> std::io::Result<()> {
    let len = u32::try_from(payload.len())
        .map_err(|_| std::io::Error::new(std::io::ErrorKind::InvalidInput, "frame too large"))?;
    if len > MAX_FRAME_BYTES {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "frame exceeds MAX_FRAME_BYTES",
        ));
    }
    writer.write_all(&len.to_le_bytes())?;
    writer.write_all(payload)?;
    writer.flush()
}

/// Reads one frame. `Ok(None)` means the peer closed the stream cleanly.
///
/// A truncated header or payload is an error: silently returning a partial frame
/// would let the UI present a half-event as if it were complete.
pub fn read_frame(reader: &mut impl Read) -> std::io::Result<Option<Vec<u8>>> {
    let mut header = [0u8; 4];
    match reader.read_exact(&mut header) {
        Ok(()) => {}
        Err(error) if error.kind() == std::io::ErrorKind::UnexpectedEof => return Ok(None),
        Err(error) => return Err(error),
    }
    let len = u32::from_le_bytes(header);
    if len == 0 {
        return Ok(None);
    }
    if len > MAX_FRAME_BYTES {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "frame exceeds MAX_FRAME_BYTES",
        ));
    }
    let mut payload = vec![0u8; len as usize];
    reader.read_exact(&mut payload)?;
    Ok(Some(payload))
}

#[cfg(test)]
mod tests {
    use super::{read_frame, write_frame, MAX_FRAME_BYTES};

    #[test]
    fn round_trips_multiple_frames() {
        let mut buffer = Vec::new();
        write_frame(&mut buffer, br#"{"event":"run_started"}"#).expect("write first");
        write_frame(&mut buffer, br#"{"event":"run_finished"}"#).expect("write second");

        let mut cursor = buffer.as_slice();
        let first = read_frame(&mut cursor)
            .expect("read first")
            .expect("first frame");
        assert_eq!(first, br#"{"event":"run_started"}"#);
        let second = read_frame(&mut cursor)
            .expect("read second")
            .expect("second frame");
        assert_eq!(second, br#"{"event":"run_finished"}"#);
        assert!(read_frame(&mut cursor).expect("clean end").is_none());
    }

    #[test]
    fn rejects_oversized_frame_on_write() {
        let oversized = vec![0u8; MAX_FRAME_BYTES as usize + 1];
        let mut buffer = Vec::new();
        assert!(write_frame(&mut buffer, &oversized).is_err());
        assert!(buffer.is_empty(), "a rejected frame writes no header bytes");
    }

    #[test]
    fn rejects_oversized_length_prefix_on_read() {
        let mut buffer = (MAX_FRAME_BYTES + 1).to_le_bytes().to_vec();
        buffer.extend_from_slice(b"partial");
        let mut cursor = buffer.as_slice();
        assert!(read_frame(&mut cursor).is_err());
    }

    #[test]
    fn treats_truncated_payload_as_error() {
        let mut buffer = 8u32.to_le_bytes().to_vec();
        buffer.extend_from_slice(b"abcd");
        let mut cursor = buffer.as_slice();
        assert!(read_frame(&mut cursor).is_err());
    }

    #[test]
    fn zero_length_marks_clean_end() {
        let mut buffer = 0u32.to_le_bytes().to_vec();
        buffer.extend_from_slice(b"ignored");
        let mut cursor = buffer.as_slice();
        assert!(read_frame(&mut cursor).expect("clean end").is_none());
    }
}
