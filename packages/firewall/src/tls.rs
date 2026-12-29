//! Interpret the visible hostname in an outbound TLS ClientHello. Input is a contiguous TCP
//! byte stream starting at the first payload. This parser never changes protocol bytes.

use crate::rules;

/// Bounds inspection before the kernel must decide whether the hostname is available.
pub const MAX_HELLO: usize = 8192;

#[derive(Debug, PartialEq, Eq)]
pub enum Hostname {
    Incomplete,
    Unknown,
    Visible(String),
}

/// The beginning of one TCP stream, anchored at the sequence after its SYN.
pub struct Prefix {
    sequence: u32,
    bytes: Vec<u8>,
    received: Vec<bool>,
    contiguous: usize,
}

impl Prefix {
    pub fn after_syn(sequence: u32) -> Self {
        Self {
            sequence: sequence.wrapping_add(1),
            bytes: Vec::new(),
            received: Vec::new(),
            contiguous: 0,
        }
    }

    pub fn push(&mut self, sequence: u32, payload: &[u8]) -> Hostname {
        let start = sequence.wrapping_sub(self.sequence) as usize;
        let Some(end) = start
            .checked_add(payload.len())
            .filter(|end| *end <= MAX_HELLO)
        else {
            return Hostname::Unknown;
        };
        if end > self.bytes.len() {
            self.bytes.resize(end, 0);
            self.received.resize(end, false);
        }
        for (offset, &byte) in (start..end).zip(payload) {
            if self.received[offset] && self.bytes[offset] != byte {
                return Hostname::Unknown;
            }
            self.bytes[offset] = byte;
            self.received[offset] = true;
        }
        self.contiguous += self.received[self.contiguous..]
            .iter()
            .take_while(|byte| **byte)
            .count();
        hostname(&self.bytes[..self.contiguous])
    }
}

pub fn hostname(mut records: &[u8]) -> Hostname {
    let mut hello = Vec::new();
    let mut consumed = 0;
    loop {
        if let Some(kind) = records.first()
            && *kind != 22
        {
            return Hostname::Unknown;
        }
        let Some(header) = records.get(..5) else {
            return Hostname::Incomplete;
        };
        if header[1] != 3 || header[2] > 3 {
            return Hostname::Unknown;
        }
        let length = usize::from(u16::from_be_bytes([header[3], header[4]]));
        consumed += 5 + length;
        if length == 0 || consumed > MAX_HELLO {
            return Hostname::Unknown;
        }
        // A complete hello can precede other handshake data in this record.
        hello.extend_from_slice(&records[5..records.len().min(5 + length)]);
        if hello.first().is_some_and(|kind| *kind != 1) {
            return Hostname::Unknown;
        }
        if let Some(length) = hello.get(1..4) {
            let length = u32::from_be_bytes([0, length[0], length[1], length[2]]) as usize;
            if length + 9 > MAX_HELLO {
                return Hostname::Unknown;
            }
            if let Some(body) = hello.get(4..4 + length) {
                return hello_name(body).map_or(Hostname::Unknown, Hostname::Visible);
            }
        }
        let Some(rest) = records.get(5 + length..) else {
            return Hostname::Incomplete;
        };
        records = rest;
    }
}

struct Fields<'a>(&'a [u8]);

impl<'a> Fields<'a> {
    fn take(&mut self, length: usize) -> Option<&'a [u8]> {
        let (part, rest) = self.0.split_at_checked(length)?;
        self.0 = rest;
        Some(part)
    }

    fn byte(&mut self) -> Option<u8> {
        Some(self.take(1)?[0])
    }

    fn word(&mut self) -> Option<u16> {
        Some(u16::from_be_bytes(self.take(2)?.try_into().ok()?))
    }

    fn small(&mut self) -> Option<&'a [u8]> {
        let length = usize::from(self.byte()?);
        self.take(length)
    }

    fn large(&mut self) -> Option<&'a [u8]> {
        let length = usize::from(self.word()?);
        self.take(length)
    }
}

fn hello_name(body: &[u8]) -> Option<String> {
    let mut body = Fields(body);
    let version = body.take(2)?;
    body.take(32)?;
    let session = body.small()?;
    let suites = body.large()?;
    let compression = body.small()?;
    if version[0] != 3
        || version[1] > 3
        || session.len() > 32
        || suites.is_empty()
        || !suites.len().is_multiple_of(2)
        || compression.is_empty()
    {
        return None;
    }
    let mut extensions = Fields(body.large()?);
    if !body.0.is_empty() {
        return None;
    }
    let mut name = None;
    while !extensions.0.is_empty() {
        let kind = extensions.word()?;
        let value = extensions.large()?;
        match kind {
            0 if name.is_none() => name = Some(server_name(value)?),
            // An encrypted offer and its GREASE decoy cannot be distinguished reliably.
            // The outer name cannot stand in for the possibly encrypted destination.
            0 | 0xfe0d => return None,
            _ => (),
        }
    }
    name
}

fn server_name(extension: &[u8]) -> Option<String> {
    let mut extension = Fields(extension);
    let mut names = Fields(extension.large()?);
    if !extension.0.is_empty() || names.byte()? != 0 {
        return None;
    }
    let value = std::str::from_utf8(names.large()?).ok()?;
    if !names.0.is_empty() || value.ends_with('.') {
        return None;
    }
    rules::domain(value)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sized(content: &[u8]) -> Vec<u8> {
        [
            u16::try_from(content.len())
                .expect("test length")
                .to_be_bytes()
                .as_slice(),
            content,
        ]
        .concat()
    }

    fn hello(name: &str, ech: bool) -> Vec<u8> {
        let sni = sized(&[&[0], sized(name.as_bytes()).as_slice()].concat());
        let mut extensions = [&[0, 0], sized(&sni).as_slice()].concat();
        if ech {
            extensions.extend([0xfe, 0x0d, 0, 1, 0]);
        }
        let mut body = vec![3, 3];
        body.extend([0; 32]);
        body.extend([0, 0, 2, 0x13, 1, 1, 0]);
        body.extend(sized(&extensions));
        let length = u32::try_from(body.len())
            .expect("test length")
            .to_be_bytes();
        [&[1], &length[1..], body.as_slice()].concat()
    }

    fn record(content: &[u8]) -> Vec<u8> {
        [&[22, 3, 1], sized(content).as_slice()].concat()
    }

    #[test]
    fn reads_visible_name_across_tcp_prefixes_and_tls_records() {
        let hello = hello("ALLOWED.test", false);
        let payload = [record(&hello[..10]), record(&hello[10..])].concat();
        for end in 0..payload.len() {
            assert_eq!(
                hostname(&payload[..end]),
                Hostname::Incomplete,
                "prefix length {end}"
            );
        }
        assert_eq!(hostname(&payload), Hostname::Visible("allowed.test".into()));
    }

    #[test]
    fn waits_for_a_gap_and_handles_retransmits_and_sequence_wrap() {
        let data = record(&hello("allowed.test", false));
        let mut prefix = Prefix::after_syn(u32::MAX - 4);
        assert_eq!(prefix.push(6, &data[10..]), Hostname::Incomplete);
        assert_eq!(prefix.push(u32::MAX - 3, &data[..5]), Hostname::Incomplete);
        assert_eq!(prefix.push(u32::MAX - 3, &data[..5]), Hostname::Incomplete);
        assert_eq!(
            prefix.push(1, &data[5..10]),
            Hostname::Visible("allowed.test".into())
        );
    }

    #[test]
    fn overlapping_conflicting_segments_leave_the_name_unknown() {
        let mut prefix = Prefix::after_syn(128);
        assert_eq!(prefix.push(129, &[22, 3]), Hostname::Incomplete);
        assert_eq!(prefix.push(130, &[4, 1]), Hostname::Unknown);
    }

    #[test]
    fn an_encrypted_or_greased_offer_never_gives_authority_to_outer_name() {
        let payload = record(&hello("outer.test", true));
        assert_eq!(
            hostname(&payload[..payload.len() - 5]),
            Hostname::Incomplete
        );
        assert_eq!(hostname(&payload), Hostname::Unknown);
    }

    #[test]
    fn rejects_non_client_hello_malformed_and_oversized_records() {
        assert_eq!(hostname(b"GET / HTTP/1.1\r\n"), Hostname::Unknown);
        assert_eq!(
            hostname(&record(&hello("192.0.2.1", false))),
            Hostname::Unknown
        );
        assert_eq!(hostname(&[22, 3, 3, 0xff, 0xff]), Hostname::Unknown);
        assert_eq!(hostname(&record(&[2, 0, 0, 0])), Hostname::Unknown);
    }
}
