//! What travels between cells: revocation log entries, signed heads, and calls.
//!
//! Everything is signed. A cell believes a revocation only if the owner signed it
//! (`ce_net_proto::SignedRevocation`), believes it is fresh only if it holds a recent head the
//! owner signed, and serves a call only if the caller signed it with the delegated key.
use ce_net_proto::identity::verify;
use ce_net_proto::{Identity, NodeId, SignedCapability, SignedRevocation};
use serde::{Deserialize, Serialize};

/// Domain tag for head signatures, so a head signature is never valid as anything else.
pub const HEAD_DOMAIN: &[u8] = b"ce-revoke-head-v1";
/// Domain tag for call signatures.
pub const CALL_DOMAIN: &[u8] = b"ce-revoke-call-v1";

/// One entry of the owner's revocation log: sequence number plus the signed revocation.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Entry {
    pub seq: u64,
    pub rev: SignedRevocation,
}

/// The owner's signed statement "my log has `seq` entries, as of `issued_ms`".
/// A cell that holds every entry up to `seq` and a head younger than its freshness bound is fresh.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Head {
    pub seq: u64,
    pub issued_ms: u64,
    pub owner: NodeId,
    pub sig: Vec<u8>,
}

fn sig64(v: &[u8]) -> Result<[u8; 64], String> {
    v.try_into().map_err(|_| "signature is not 64 bytes".to_string())
}

impl Head {
    fn bytes(seq: u64, issued_ms: u64, owner: &NodeId) -> Vec<u8> {
        bincode::serialize(&(HEAD_DOMAIN, seq, issued_ms, owner)).unwrap_or_default()
    }

    pub fn sign(owner: &Identity, seq: u64, issued_ms: u64) -> Head {
        let id = owner.node_id();
        let sig = owner.sign(&Self::bytes(seq, issued_ms, &id)).to_vec();
        Head { seq, issued_ms, owner: id, sig }
    }

    pub fn verify(&self) -> Result<(), String> {
        verify(&self.owner, &Self::bytes(self.seq, self.issued_ms, &self.owner), &sig64(&self.sig)?)
            .map_err(|e| e.to_string())
    }
}

/// A call to a cell, signed by the caller's key and carrying its capability chain.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Call {
    pub id: u64,
    pub cell: String,
    pub input: String,
    pub requester: NodeId,
    pub chain: Vec<SignedCapability>,
    pub sig: Vec<u8>,
}

impl Call {
    fn bytes(id: u64, cell: &str, input: &str, requester: &NodeId) -> Vec<u8> {
        bincode::serialize(&(CALL_DOMAIN, id, cell, input, requester)).unwrap_or_default()
    }

    pub fn sign(key: &Identity, id: u64, cell: &str, input: &str, chain: Vec<SignedCapability>) -> Call {
        let requester = key.node_id();
        let sig = key.sign(&Self::bytes(id, cell, input, &requester)).to_vec();
        Call { id, cell: cell.to_string(), input: input.to_string(), requester, chain, sig }
    }

    pub fn verify(&self) -> Result<(), String> {
        verify(&self.requester, &Self::bytes(self.id, &self.cell, &self.input, &self.requester), &sig64(&self.sig)?)
            .map_err(|e| format!("call signature: {e}"))
    }
}

/// A cell's answer. `at_us` is when the cell decided, on the process clock.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Reply {
    pub id: u64,
    pub cell: String,
    pub ok: bool,
    pub reason: String,
    pub output: String,
    pub at_us: u64,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub enum Msg {
    /// A revocation log entry (pushed by revoke.publish, gossiped onward by revoke.sync).
    Entry(Entry),
    /// A signed head.
    Head(Head),
    /// "I hold every entry up to `have`; send me the rest and your head."
    Want { have: u64 },
    Call(Call),
    Reply(Reply),
}

pub fn enc(m: &Msg) -> Vec<u8> {
    bincode::serialize(m).unwrap_or_default()
}

pub fn dec(b: &[u8]) -> Option<Msg> {
    bincode::deserialize(b).ok()
}
