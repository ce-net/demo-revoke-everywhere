//! The end-to-end rule, with a short bound so it runs in seconds: every connected cell refuses the
//! revoked key within the propagation bound, the partitioned cell refuses within its freshness
//! bound (and refuses every key while stale), and after it reconnects it refuses the revoked key
//! as revoked and accepts other keys again. No cell accepts after max(propagation, bound).
use demo_revoke_everywhere::sim::{trial, SimCfg};
use std::path::Path;

#[test]
fn revoke_is_refused_everywhere_within_bounds() {
    let exe = Path::new(env!("CARGO_BIN_EXE_demo-revoke-everywhere"));
    for run in 1..=3 {
        let t = trial(SimCfg::new(exe, 2_000, &[]), run, 2_000, |_| {}).expect("trial runs");
        assert!(t.violations.is_empty(), "run {run}: {:#?}", t.violations);
        let part = t.cells.iter().find(|c| c.partitioned).unwrap();
        assert!(part.refuses_after_ms <= 2_000.0, "{part:?}");
        assert!(part.reason.starts_with("stale"), "{part:?}");
        for c in t.cells.iter().filter(|c| !c.partitioned) {
            assert!(c.reason.contains("revoked"), "{c:?}");
        }
        assert!(t.stale_refuses_other_key);
        assert!(t.after_heal_b_accepted);
    }
}
