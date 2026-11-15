//! Revoke once, refused everywhere.
//!
//! Reusable cells:
//! - [`publish`] (`revoke.publish`): the owner's signed revocation log and signed heads;
//! - [`sync`] (`revoke.sync`): a cell's view of that log, with a freshness bound that fails closed;
//! - [`gate`]: the check in front of every cell (signed call, fresh, `ce_net_proto::authorize`);
//! - [`cells`]: six sample cells on the ce-net-hello-cell-rust contract (one JSON line in, one out).
pub mod cells;
pub mod clock;
pub mod directory;
pub mod gate;
pub mod grid;
pub mod node;
pub mod publish;
pub mod sim;
pub mod sync;
pub mod wire;
