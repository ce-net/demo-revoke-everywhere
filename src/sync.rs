//! `revoke.sync`: what one cell knows about the owner's revocation log, and whether that
//! knowledge is fresh enough to serve.
//!
//! Rules (fail closed):
//! - an entry counts only if the owner signed it; it takes effect the moment it arrives, even
//!   if earlier entries are still missing;
//! - a head counts only if the owner signed it, and the cell adopts it only once it holds every
//!   entry up to the head's `seq`;
//! - the cell is fresh while its adopted head is younger than `bound_ms`. When it is not fresh it
//!   refuses every call, whatever key is presented, until it syncs again.
use crate::clock::now_us;
use crate::wire::{Entry, Head};
use ce_net_proto::NodeId;
use std::collections::{BTreeMap, HashMap, HashSet};

pub struct SyncState {
    pub owner: NodeId,
    pub bound_ms: u64,
    entries: BTreeMap<u64, Entry>,
    revoked: HashSet<(NodeId, u64)>,
    head: Option<Head>,
    pending: Option<Head>,
    /// When (process clock, us) this cell first learned each revocation.
    learned_us: HashMap<(NodeId, u64), u64>,
}

impl SyncState {
    pub fn new(owner: NodeId, bound_ms: u64) -> SyncState {
        SyncState {
            owner,
            bound_ms,
            entries: BTreeMap::new(),
            revoked: HashSet::new(),
            head: None,
            pending: None,
            learned_us: HashMap::new(),
        }
    }

    /// The highest `seq` such that every entry `1..=seq` is held.
    pub fn have(&self) -> u64 {
        let mut n = 0;
        while self.entries.contains_key(&(n + 1)) {
            n += 1;
        }
        n
    }

    /// Take an entry. Returns true if it was new and valid (so it should be gossiped onward).
    pub fn on_entry(&mut self, e: Entry) -> bool {
        if e.seq == 0 || self.entries.contains_key(&e.seq) {
            return false;
        }
        if e.rev.revocation.issuer != self.owner || e.rev.verify_sig().is_err() {
            return false;
        }
        let key = (e.rev.revocation.issuer, e.rev.revocation.nonce);
        self.revoked.insert(key);
        self.learned_us.entry(key).or_insert_with(now_us);
        self.entries.insert(e.seq, e);
        if self.pending.as_ref().is_some_and(|p| self.have() >= p.seq) {
            let p = self.pending.take().unwrap();
            self.adopt(p);
        }
        true
    }

    fn adopt(&mut self, h: Head) {
        if self.head.as_ref().is_none_or(|c| h.issued_ms > c.issued_ms) {
            self.head = Some(h);
        }
    }

    /// Take a head. Returns true if it names entries this cell does not hold yet.
    pub fn on_head(&mut self, h: Head) -> bool {
        if h.owner != self.owner || h.verify().is_err() {
            return false;
        }
        if self.have() >= h.seq {
            self.adopt(h);
            false
        } else {
            if self.pending.as_ref().is_none_or(|p| h.issued_ms > p.issued_ms) {
                self.pending = Some(h);
            }
            true
        }
    }

    pub fn head(&self) -> Option<&Head> {
        self.head.as_ref()
    }

    pub fn entries_after(&self, have: u64) -> Vec<Entry> {
        self.entries.range(have + 1..).map(|(_, e)| e.clone()).collect()
    }

    pub fn is_revoked(&self, issuer: &NodeId, nonce: u64) -> bool {
        self.revoked.contains(&(*issuer, nonce))
    }

    pub fn learned_us(&self, issuer: &NodeId, nonce: u64) -> Option<u64> {
        self.learned_us.get(&(*issuer, nonce)).copied()
    }

    /// Ok if the adopted head is younger than `bound_ms` at `now_ms`.
    pub fn fresh(&self, now_ms: u64) -> Result<(), String> {
        match &self.head {
            None => Err("not synced: no signed head yet".into()),
            Some(h) => {
                let age = now_ms.saturating_sub(h.issued_ms);
                if age >= self.bound_ms {
                    Err(format!("stale: newest signed head is {age} ms old, bound {} ms", self.bound_ms))
                } else {
                    Ok(())
                }
            }
        }
    }

    /// Milliseconds of freshness left (negative once stale).
    pub fn fresh_left_ms(&self, now_ms: u64) -> i64 {
        match &self.head {
            None => -1,
            Some(h) => h.issued_ms as i64 + self.bound_ms as i64 - now_ms as i64,
        }
    }
}
