//! Bounded first-payload inspection for application site rules. Only kernel queue IDs and the
//! ClientHello prefix are retained until a verdict has been reached.

use std::time::{Duration, Instant};

use palladium_firewall::packet::Tcp;
use palladium_firewall::tls::{Hostname, Prefix};

pub const MAX_FLOWS: usize = 8192;
pub const MAX_HELD: usize = 256;
const MAX_SEGMENTS: usize = 16;

pub struct SiteFlow {
    pub app: usize,
    pub syn: u32,
    pub pending: Vec<u32>,
    pub verdict: Option<bool>,
    prefix: Prefix,
    waiting_since: Option<Instant>,
}

impl SiteFlow {
    pub fn new(app: usize, syn: u32) -> Self {
        Self {
            app,
            syn,
            pending: Vec::new(),
            verdict: None,
            prefix: Prefix::after_syn(syn),
            waiting_since: None,
        }
    }

    pub fn inspect(&mut self, packet: &Tcp<'_>, id: u32, can_hold: bool, now: Instant) -> Hostname {
        self.waiting_since.get_or_insert(now);
        if !can_hold || self.pending.len() >= MAX_SEGMENTS || packet.syn {
            return Hostname::Unknown;
        }
        let name = self.prefix.push(packet.sequence, packet.payload);
        if name == Hostname::Incomplete {
            self.pending.push(id);
        }
        name
    }

    pub fn timed_out(&self, now: Instant) -> bool {
        self.verdict.is_none()
            && self
                .waiting_since
                .is_some_and(|since| now.duration_since(since) >= Duration::from_secs(2))
    }

    pub fn settle(&mut self, allow: bool) -> Vec<u32> {
        self.verdict = Some(allow);
        self.prefix = Prefix::after_syn(self.syn);
        std::mem::take(&mut self.pending)
    }
}
