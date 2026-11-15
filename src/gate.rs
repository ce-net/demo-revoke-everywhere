//! The gate in front of every cell: fresh, signed, authorized, not revoked, or refused.
use crate::sync::SyncState;
use crate::wire::Call;
use ce_net_proto::{authorize, NodeId};

/// The one ability the demo key carries.
pub const ABILITY: &str = "call";

/// Decide one call. Order: the caller signed it; this cell is fresh; the chain roots at the owner,
/// every link verifies and none is revoked (`ce_net_proto::authorize`).
pub fn decide(state: &SyncState, self_id: &NodeId, call: &Call, now_ms: u64) -> Result<(), String> {
    call.verify()?;
    state.fresh(now_ms)?;
    authorize(self_id, &[state.owner], &[], now_ms / 1000, &call.requester, ABILITY, &call.chain, &|i, n| {
        state.is_revoked(i, n)
    })
}
