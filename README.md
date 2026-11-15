# Revoke once, refused everywhere

Six cells all accept one delegated key. You press revoke. A live grid turns each cell red the moment it refuses the
key, and shows the milliseconds since the revoke.

One cell is cut off from the network that carries revocations, so it cannot hear this one. It keeps serving until its
**freshness bound of 30 s** runs out. Then it refuses every call, with any key, until it syncs again. The page states
this bound before you press the button.

Page (a replay of a recorded run): https://ce-net.github.io/demo-demo-revoke-everywhere/

## Run it (under 5 minutes)

You need Rust 1.82 or newer (`rustup`) and git. Nothing else, and no account.

```sh
git clone https://github.com/ce-net/demo-demo-revoke-everywhere
cd demo-demo-revoke-everywhere
cargo run --release -- grid
```

Open http://127.0.0.1:8090/ and press **Revoke the key**. The first build takes 1 to 2 minutes.

Or do it in the terminal, without the page:

```sh
cargo run --release -- revoke
```

Expected (your milliseconds will differ):

```
six cells accept one delegated key. freshness bound 30 s: a cell with no signed head for 30 s refuses everything.
clock.now is cut off from the revocation feed just before the revoke.
syncing, then revoking...
  refused  text.upper        28.8 ms after the revoke  (link 0: capability revoked)
  refused  text.words        29.2 ms after the revoke  (link 0: capability revoked)
  refused  math.sum          29.5 ms after the revoke  (link 0: capability revoked)
  refused  hash.sha256       29.9 ms after the revoke  (link 0: capability revoked)
  refused  hello.greet       31.4 ms after the revoke  (link 0: capability revoked)
  refused  clock.now      29103.9 ms after the revoke  (stale: newest signed head is 30006 ms old, bound 30000 ms)
...
cell          refuses after ms   first seen ms   last accept ms  reason
hello.greet               31.2            31.4                -  link 0: capability revoked
text.upper                 1.7            28.8                -  link 0: capability revoked
clock.now*             29097.8         29103.9          29083.6  stale: newest signed head is 30006 ms old, bound 30000 ms
...
OK: no cell accepted the revoked key after its bound.
```

The command exits non-zero if any cell accepts the revoked key after its bound. `cargo test` runs the same check
3 times with a 2 s bound, so it finishes in seconds.

## Proof

Recorded on one Linux machine, 20 runs, freshness bound 30 s. Each figure is milliseconds after the owner signed the revocation.

| cell | refuses after, p50 ms | refuses after, max ms | first refusal seen, max ms | last accept, max ms |
|---|---:|---:|---:|---:|
| hello.greet | 1.4 | 20.2 | 76.4 | 19.7 |
| text.upper | 1.2 | 11.2 | 76.8 | 4.0 |
| text.words | 1.3 | 30.1 | 78.5 | 16.0 |
| math.sum | 1.5 | 15.9 | 77.1 | 5.0 |
| hash.sha256 | 1.8 | 22.5 | 77.5 | 2.4 |
| clock.now (partitioned) | 29727.9 | 29895.9 | 29921.8 | 29893.0 |

The cut-off cell refuses a little before 30 s, because its bound runs from the last head it heard. That head was signed up to 1 s before the revoke.

Partitioned cell, once its bound ran out: refused the other, never-revoked key too in 20 of 20 runs (fails closed, refuses everything).

After reconnecting it synced in p50 10.2 ms, max 29.4 ms, then refused the revoked key as revoked and accepted the other key again in 20 of 20 runs.

Rule checked on every run: no cell accepts the revoked key after max(propagation bound, freshness bound) = 30000 ms; a connected cell refuses within 2000 ms; the partitioned cell refuses within 30000 ms. Violations: 0.

Every run is in [`results/runs.json`](results/runs.json), and the table is
[`results/TIMING.md`](results/TIMING.md). Re-record both with `cargo run --release -- bench` (20 runs, about 13
minutes).

"Refuses after" is the moment a cell starts refusing the revoked key: when it received the signed revocation or, for
the cut-off cell, when its newest signed head turned 30 s old. "First refusal seen" is what the caller observed: it
sends one signed call to every cell every 20 ms, so this figure is up to 20 ms later.

[CI](.github/workflows/ci.yml) checks on every push that **no cell accepts the revoked key after max(propagation
bound, freshness bound)**. It runs the unit tests, the 3-run check with a 2 s bound, one full run with the 30 s bound,
and one run that wraps the real public hello-cell binary and finds the cells through the public local-dev-sim
directory.

## How it works

The key is a [ce-net-proto](https://github.com/ce-net/ce-net-proto) capability: the owner signs a grant to the
delegated key, and every cell checks it with `ce_net_proto::authorize`. A revocation is a
`ce_net_proto::SignedRevocation` naming that grant. Only the owner can sign it, and any cell can verify it offline.

Reusable cells, each in its own file:

| Cell | File | Does |
|---|---|---|
| `revoke.publish` | [`src/publish.rs`](src/publish.rs) | The owner's revocation log. Each entry is a signed revocation. A **head** is the owner's signature over the log length and the current time. A new head is signed every second. |
| `revoke.sync` | [`src/sync.rs`](src/sync.rs) | What one cell knows. An entry counts only if the owner signed it, and it takes effect on arrival. A head counts only if the owner signed it and the cell holds every entry it names. The cell is **fresh** while its head is younger than the bound. When it is not fresh, it refuses everything (fails closed). |
| gate | [`src/gate.rs`](src/gate.rs) | In front of every cell. It checks that the call is signed by the caller, that the cell is fresh, and that the chain roots at the owner, verifies and is not revoked. |
| six sample cells | [`src/cells.rs`](src/cells.rs), [`cells/`](cells) | `hello.greet`, `text.upper`, `text.words`, `math.sum`, `hash.sha256`, `clock.now`. Each one follows the [ce-net-hello-cell-rust](https://github.com/ce-net/ce-net-hello-cell-rust) contract: one JSON line in on stdin, one JSON line out on stdout, with the shape declared in `cell.toml`. The gate runs each accepted call as a fresh process. |

On the wire ([`src/node.rs`](src/node.rs)), every cell has its own UDP socket on 127.0.0.1, and real packets travel
between them:

- **Revoke.** The owner pushes the new entry to 2 random cells and sends a new signed head to every cell.
- **Gossip.** A cell that gets a new entry forwards it to 2 random peers.
- **Catch-up.** Every 200 ms, each cell sends a random peer what it has. The peer sends back any entries it is
  missing.

The cut-off cell drops every sync packet. It still answers calls, because it is cut off from the revocation feed and
not from its callers.

Why the bound matters: without it, a cell that never hears the revocation would accept the key forever. With it, the
worst case is known in advance: no cell accepts the revoked key later than 30 s after the revoke.

## Use your own cell

Any program that reads one JSON line and writes one JSON line can stand in for a sample cell:

```sh
git clone https://github.com/ce-net/ce-net-hello-cell-rust ../hello
cargo build --release --manifest-path ../hello/Cargo.toml
cargo run --release -- revoke --cell hello.greet=../hello/target/release/cell
```

To publish the cells in a ce-net directory and let the caller find them by search, use the local mock from
[ce-net-local-dev-sim](https://github.com/ce-net/ce-net-local-dev-sim):

```sh
git clone https://github.com/ce-net/ce-net-local-dev-sim ../sim
python3 ../sim/cenet_mock.py 7878 &
cargo run --release -- revoke --directory http://127.0.0.1:7878/mcp
```

Options: `--bound-s N` (the freshness bound), `--prop-ms N` (the propagation bound the check holds connected cells
to, 2000 by default), `--runs N` and `--out DIR` for `bench`, and `--port N` for `grid`.

## What this does not show

- All six cells run in one process on one machine and talk over loopback UDP, so they share one clock and the
  timings have no clock skew. Over a real network, propagation takes longer by the network round trip. The bound
  still holds, because it depends only on the signed head time and the cell's own clock.
- The recorded runs were taken on one shared, heavily loaded Linux machine. On an idle laptop, propagation is
  usually faster.
- Calls carry no replay protection, and the log lives in the owner's memory. Both are out of scope for this demo.

## License

Apache-2.0. See [LICENSE](LICENSE) and [NOTICE](NOTICE).
