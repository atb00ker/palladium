use std::io::{self, Write};

use serde::Serialize;
use serde::de::DeserializeOwned;

use crate::pipe::transfer::Transfer;

pub(crate) fn read<T: DeserializeOwned>(transfer: &Transfer<'_>, limit: usize) -> io::Result<T> {
    let mut header = [0; 4];
    transfer.read_exact(&mut header)?;
    let length = length(header, limit)?;
    let mut bytes = vec![0; length];
    transfer.read_exact(&mut bytes)?;
    serde_json::from_slice(&bytes).map_err(invalid)
}

pub(crate) fn encode(data: &impl Serialize, limit: usize) -> io::Result<Vec<u8>> {
    let mut frame = Frame {
        bytes: vec![0; 4],
        limit: limit + 4,
    };
    serde_json::to_writer(&mut frame, data).map_err(invalid)?;
    let length = (frame.bytes.len() - 4) as u32;
    frame.bytes[..4].copy_from_slice(&length.to_le_bytes());
    Ok(frame.bytes)
}

struct Frame {
    bytes: Vec<u8>,
    limit: usize,
}

impl Write for Frame {
    fn write(&mut self, data: &[u8]) -> io::Result<usize> {
        if data.len() > self.limit - self.bytes.len() {
            return Err(invalid("The firewall message is too large."));
        }
        self.bytes.extend_from_slice(data);
        Ok(data.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

fn length(header: [u8; 4], limit: usize) -> io::Result<usize> {
    let length = u32::from_le_bytes(header) as usize;
    if !(1..=limit).contains(&length) {
        return Err(invalid("The firewall message has an invalid size."));
    }
    Ok(length)
}

fn invalid(error: impl Into<Box<dyn std::error::Error + Send + Sync>>) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, error)
}

#[cfg(test)]
mod tests {
    use super::*;

    use palladium_firewall::contract::Request;

    #[test]
    fn emits_a_little_endian_length_and_typed_payload() {
        let frame = encode(&Request::Status, 64).expect("encode status request");
        assert_eq!(&frame[..4], &[15, 0, 0, 0]);
        assert_eq!(&frame[4..], br#"{"op":"status"}"#);
        assert_eq!(frame, encode(&Request::Status, 15).expect("exact limit"));
        assert!(encode(&Request::Status, 14).is_err());
    }

    #[test]
    fn refuses_empty_and_oversized_lengths() {
        assert!(length(0_u32.to_le_bytes(), 64).is_err());
        assert_eq!(length(64_u32.to_le_bytes(), 64).expect("exact limit"), 64);
        assert!(length(65_u32.to_le_bytes(), 64).is_err());
    }
}
