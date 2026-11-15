//! `revoke.publish`: the owner's revocation log.
//!
//! The owner (the root that issued the delegated key) appends signed revocation entries and signs
//! a head over the log length and the current time. Cells never trust an entry or head the owner
//! did not sign. Reusable: it holds no network code; `node::run_publisher` puts it on the wire.
use crate::clock::unix_ms;
use crate::wire::{Entry, Head};
use ce_net_proto::{Identity, SignedRevocation};

pub struct Publisher {
    owner: Identity,
    log: Vec<Entry>,
}

impl Publisher {
    pub fn new(owner: Identity) -> Publisher {
        Publisher { owner, log: Vec::new() }
    }

    /// Append a signed revocation of the owner's capability `nonce`. `not_after` is how long cells
    /// must keep the record (0 = forever, for a capability with no expiry).
    pub fn revoke(&mut self, nonce: u64, not_after: u64) -> Entry {
        let e = Entry { seq: self.log.len() as u64 + 1, rev: SignedRevocation::issue(&self.owner, nonce, not_after) };
        self.log.push(e.clone());
        e
    }

    /// A head signed now.
    pub fn head(&self) -> Head {
        Head::sign(&self.owner, self.log.len() as u64, unix_ms())
    }

    pub fn len(&self) -> u64 {
        self.log.len() as u64
    }

    pub fn is_empty(&self) -> bool {
        self.log.is_empty()
    }

    /// Every entry after `have`.
    pub fn entries_after(&self, have: u64) -> Vec<Entry> {
        self.log.iter().filter(|e| e.seq > have).cloned().collect()
    }
}
