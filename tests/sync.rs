//! revoke.sync refuses what the owner did not sign, and fails closed when stale.
use demo_revoke_everywhere::clock::{random_identity, unix_ms};
use demo_revoke_everywhere::publish::Publisher;
use demo_revoke_everywhere::sync::SyncState;
use demo_revoke_everywhere::wire::{Entry, Head};
use ce_net_proto::{Identity, SignedRevocation};

fn owner() -> (Identity, Publisher) {
    let o = random_identity();
    let p = Publisher::new(Identity::from_secret_bytes(&o.secret_bytes()));
    (o, p)
}

#[test]
fn signed_entry_revokes_and_forged_entry_does_not() {
    let (o, mut p) = owner();
    let mut s = SyncState::new(o.node_id(), 30_000);
    let stranger = random_identity();
    // A stranger signs a "revocation" and claims slot 1 of the owner's log: ignored.
    let forged = Entry { seq: 1, rev: SignedRevocation::issue(&stranger, 7, 0) };
    assert!(!s.on_entry(forged));
    assert!(!s.is_revoked(&o.node_id(), 7));
    let e = p.revoke(7, 0);
    assert!(s.on_entry(e.clone()));
    assert!(s.is_revoked(&o.node_id(), 7));
    assert!(!s.on_entry(e), "a duplicate is not new, so it is not gossiped again");
}

#[test]
fn head_needs_owner_signature_and_every_entry() {
    let (o, mut p) = owner();
    let mut s = SyncState::new(o.node_id(), 30_000);
    assert!(s.fresh(unix_ms()).is_err(), "never synced: fail closed");
    let mut fake = Head::sign(&random_identity(), 0, unix_ms());
    fake.owner = o.node_id();
    assert!(!s.on_head(fake));
    assert!(s.fresh(unix_ms()).is_err(), "a forged head does not make a cell fresh");
    let e = p.revoke(1, 0);
    assert!(s.on_head(p.head()), "head names an entry we lack: ask for it");
    assert!(s.fresh(unix_ms()).is_err(), "not fresh until it holds every entry the head names");
    s.on_entry(e);
    assert!(s.fresh(unix_ms()).is_ok());
}

#[test]
fn stale_at_the_bound() {
    let (o, p) = owner();
    let mut s = SyncState::new(o.node_id(), 1_000);
    let h = p.head();
    let t = h.issued_ms;
    let _ = s.on_head(h);
    assert!(s.fresh(t + 999).is_ok());
    assert!(s.fresh(t + 1_000).unwrap_err().starts_with("stale"));
}
