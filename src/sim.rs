//! Six cells, one publisher and one caller on 127.0.0.1, and the timed revoke trial.
use crate::cells::{CellCmd, PARTITIONED, SAMPLES};
use crate::clock::{now_us, random_identity, unix_ms_to_us, Rng};
use crate::gate::ABILITY;
use crate::node::{run_cell, run_prober, run_publisher, CellNode, CellStats, Probe, PubCmd};
use crate::publish::Publisher;
use crate::sync::SyncState;
use ce_net_proto::{Caveats, Identity, NodeId, Resource, SignedCapability};
use serde::Serialize;
use std::net::UdpSocket;
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{channel, Sender};
use std::sync::{Arc, Mutex};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

/// Key 0 is the delegated key every cell accepts and the demo revokes. Key 1 is a second, never
/// revoked key, used to show a stale cell refuses everything and recovers after it syncs.
pub const KEY_A: usize = 0;
pub const KEY_B: usize = 1;
const NONCE_A: u64 = 1;
const NONCE_B: u64 = 2;

#[derive(Clone, Debug)]
pub struct SimCfg {
    pub bound_ms: u64,
    pub probe_ms: u64,
    pub head_ms: u64,
    pub cells: Vec<(String, CellCmd)>,
    pub partitioned: usize,
    /// Optional ce-net directory (e.g. ce-net-local-dev-sim): publish the cells there and let the
    /// caller find them by search.
    pub directory: Option<String>,
}

impl SimCfg {
    /// The six sample cells, run as `<exe> cell <name>`, with optional replacements
    /// (`name=path` runs that binary for that cell).
    pub fn new(exe: &Path, bound_ms: u64, overrides: &[(String, CellCmd)]) -> SimCfg {
        let cells: Vec<(String, CellCmd)> = SAMPLES
            .iter()
            .map(|(n, _)| {
                let cmd = overrides.iter().find(|(o, _)| o == n).map(|(_, c)| c.clone()).unwrap_or_else(|| CellCmd::builtin(exe, n));
                (n.to_string(), cmd)
            })
            .collect();
        let partitioned = cells.iter().position(|(n, _)| n == PARTITIONED).unwrap_or(5);
        SimCfg { bound_ms, probe_ms: 20, head_ms: 1000, cells, partitioned, directory: None }
    }
}

pub struct Sim {
    pub cfg: SimCfg,
    pub owner: NodeId,
    pub cells: Vec<CellNode>,
    pub probes: Arc<Mutex<Vec<Probe>>>,
    pub targets: Arc<Mutex<Vec<(usize, usize)>>>,
    pub revoked_at_us: Option<u64>,
    pub_tx: Sender<PubCmd>,
    stop: Arc<AtomicBool>,
    threads: Vec<JoinHandle<()>>,
}

fn grant(owner: &Identity, to: &Identity, nonce: u64) -> Vec<SignedCapability> {
    vec![SignedCapability::issue(owner, to.node_id(), vec![ABILITY.into()], Resource::Any, Caveats::default(), nonce, None)]
}

impl Sim {
    pub fn start(cfg: SimCfg) -> std::io::Result<Sim> {
        let owner = random_identity();
        let owner_id = owner.node_id();
        let key_a = random_identity();
        let key_b = random_identity();
        let keys = vec![
            (Identity::from_secret_bytes(&key_a.secret_bytes()), grant(&owner, &key_a, NONCE_A)),
            (Identity::from_secret_bytes(&key_b.secret_bytes()), grant(&owner, &key_b, NONCE_B)),
        ];
        let stop = Arc::new(AtomicBool::new(false));
        let pub_sock = UdpSocket::bind("127.0.0.1:0")?;
        let pub_addr = pub_sock.local_addr()?;
        let socks: Vec<UdpSocket> = (0..cfg.cells.len()).map(|_| UdpSocket::bind("127.0.0.1:0")).collect::<Result<_, _>>()?;
        let addrs: Vec<_> = socks.iter().map(|s| s.local_addr()).collect::<Result<_, _>>()?;
        let mut cells = Vec::new();
        let mut threads = Vec::new();
        for (i, sock) in socks.into_iter().enumerate() {
            let (name, cmd) = cfg.cells[i].clone();
            let me = random_identity();
            let state = Arc::new(Mutex::new(SyncState::new(owner_id, cfg.bound_ms)));
            let partitioned = Arc::new(AtomicBool::new(false));
            let stats = Arc::new(Mutex::new(CellStats::default()));
            let mut peers: Vec<_> = addrs.iter().enumerate().filter(|(j, _)| *j != i).map(|(_, a)| *a).collect();
            peers.push(pub_addr);
            cells.push(CellNode {
                name: name.clone(),
                id: me.node_id(),
                addr: addrs[i],
                state: state.clone(),
                partitioned: partitioned.clone(),
                stats: stats.clone(),
            });
            let stop2 = stop.clone();
            threads.push(std::thread::spawn(move || run_cell(sock, name, me, cmd, peers, state, partitioned, stats, stop2)));
        }
        let (pub_tx, pub_rx) = channel();
        {
            let (stop2, addrs2, head_every) = (stop.clone(), addrs.clone(), Duration::from_millis(cfg.head_ms));
            let publisher = Publisher::new(owner);
            threads.push(std::thread::spawn(move || run_publisher(pub_sock, publisher, addrs2, head_every, pub_rx, stop2)));
        }
        let probes = Arc::new(Mutex::new(Vec::new()));
        let targets = Arc::new(Mutex::new((0..cfg.cells.len()).map(|i| (i, KEY_A)).collect::<Vec<_>>()));
        {
            let sock = UdpSocket::bind("127.0.0.1:0")?;
            let mut named: Vec<_> = cfg.cells.iter().map(|(n, _)| n.clone()).zip(addrs.iter().copied()).collect();
            if let Some(url) = &cfg.directory {
                let tag = format!("{:06x}", Rng::new().next_u64() & 0xff_ffff);
                let found = crate::directory::publish_and_find(url, &tag, &named).map_err(std::io::Error::other)?;
                for (slot, addr) in named.iter_mut().zip(found) {
                    slot.1 = addr;
                }
            }
            let (t2, p2, s2, every) = (targets.clone(), probes.clone(), stop.clone(), Duration::from_millis(cfg.probe_ms));
            threads.push(std::thread::spawn(move || run_prober(sock, keys, named, t2, every, p2, s2)));
        }
        Ok(Sim { cfg, owner: owner_id, cells, probes, targets, revoked_at_us: None, pub_tx, stop, threads })
    }

    pub fn set_partition(&self, cell: usize, on: bool) {
        self.cells[cell].partitioned.store(on, Ordering::Relaxed);
    }

    /// Revoke key A. Returns the instant (process clock, us) the owner signed the revocation.
    pub fn revoke(&mut self) -> u64 {
        let (tx, rx) = channel();
        self.pub_tx.send(PubCmd::Revoke { nonce: NONCE_A, reply: tx }).expect("publisher running");
        let t0 = rx.recv().expect("publisher answered");
        self.revoked_at_us = Some(t0);
        t0
    }

    /// When cell `i` learned that key A is revoked (process clock, us).
    pub fn learned_a_us(&self, i: usize) -> Option<u64> {
        self.cells[i].state.lock().unwrap().learned_us(&self.owner, NONCE_A)
    }

    /// The instant (process clock, us) at which cell `i` stops being fresh.
    pub fn stale_at_us(&self, i: usize) -> Option<i64> {
        let s = self.cells[i].state.lock().unwrap();
        s.head().map(|h| unix_ms_to_us(h.issued_ms + s.bound_ms))
    }

    pub fn probes_since(&self, t: u64) -> Vec<Probe> {
        self.probes.lock().unwrap().iter().filter(|p| p.at_us >= t).cloned().collect()
    }

    pub fn wait_until(&self, timeout: Duration, mut f: impl FnMut(&Sim) -> bool) -> bool {
        let end = Instant::now() + timeout;
        while Instant::now() < end {
            if f(self) {
                return true;
            }
            std::thread::sleep(Duration::from_millis(2));
        }
        f(self)
    }

    pub fn stop(self) {
        self.stop.store(true, Ordering::Relaxed);
        for t in self.threads {
            let _ = t.join();
        }
    }
}

#[derive(Serialize, Clone, Debug)]
pub struct CellResult {
    pub cell: String,
    pub partitioned: bool,
    /// Milliseconds from the revoke until this cell refuses key A: when it learned the revocation,
    /// or (partitioned) when its freshness bound ran out.
    pub refuses_after_ms: f64,
    /// The first refusal of key A the caller saw, in ms after the revoke.
    pub first_refusal_seen_ms: Option<f64>,
    /// The last call with key A this cell accepted after the revoke, in ms (None = none at all).
    pub last_accept_ms: Option<f64>,
    pub reason: String,
}

#[derive(Serialize, Clone, Debug)]
pub struct Trial {
    pub run: usize,
    pub bound_ms: u64,
    pub propagation_bound_ms: u64,
    pub cells: Vec<CellResult>,
    /// The partitioned cell, after its bound: did it also refuse key B (never revoked)?
    pub stale_refuses_other_key: bool,
    pub stale_reason: String,
    /// After the partition heals: ms until the cell is fresh again.
    pub heal_sync_ms: Option<f64>,
    /// After healing: key A refused as revoked, key B accepted again.
    pub after_heal_a: String,
    pub after_heal_b_accepted: bool,
    /// What each cell answered to its first accepted call (cell name, output line).
    pub outputs: Vec<(String, String)>,
    pub violations: Vec<String>,
}

fn ms(us: i64) -> f64 {
    (us as f64 / 1000.0 * 10.0).round() / 10.0
}

/// One full run: sync, cut off the partitioned cell, revoke, watch every cell refuse, wait out the
/// freshness bound, heal, check. `prop_bound_ms` is what CI holds the connected cells to.
pub fn trial(cfg: SimCfg, run: usize, prop_bound_ms: u64, mut progress: impl FnMut(&CellResult)) -> std::io::Result<Trial> {
    let n = cfg.cells.len();
    let f = cfg.partitioned;
    let bound_ms = cfg.bound_ms;
    let mut sim = Sim::start(cfg)?;
    let mut violations = Vec::new();

    // 1. Every cell is fresh and has accepted key A.
    let t_start = now_us();
    let ready = sim.wait_until(Duration::from_secs(10), |s| {
        let p = s.probes_since(t_start);
        (0..n).all(|i| p.iter().any(|x| x.cell == i && x.key == KEY_A && x.ok))
    });
    if !ready {
        violations.push("not every cell accepted key A before the revoke".into());
    }
    let outputs: Vec<(String, String)> = {
        let p = sim.probes_since(t_start);
        (0..n)
            .map(|i| {
                let o = p.iter().find(|x| x.cell == i && x.ok).map(|x| x.output.clone()).unwrap_or_default();
                (sim.cells[i].name.clone(), o)
            })
            .collect()
    };
    for (name, o) in &outputs {
        if serde_json::from_str::<serde_json::Value>(o).is_err() {
            violations.push(format!("{name}: accepted, but the cell gave no JSON line: {o:?}"));
        }
    }
    sim.targets.lock().unwrap().push((f, KEY_B));
    // Revoke at a random point between two heads, so the partitioned cell's head age varies.
    std::thread::sleep(Duration::from_millis(200 + (Rng::new().below(1000) as u64)));

    // 2. Cut off the partitioned cell, then revoke.
    sim.set_partition(f, true);
    let t0 = sim.revoke();
    let mut reported = vec![false; n];
    let deadline = Instant::now() + Duration::from_millis(bound_ms + 5000);
    while Instant::now() < deadline && reported.iter().any(|r| !r) {
        let p = sim.probes_since(t0);
        for i in 0..n {
            if !reported[i] {
                if let Some(x) = p.iter().find(|x| x.cell == i && x.key == KEY_A && !x.ok) {
                    reported[i] = true;
                    progress(&CellResult {
                        cell: sim.cells[i].name.clone(),
                        partitioned: i == f,
                        refuses_after_ms: ms(x.at_us as i64 - t0 as i64),
                        first_refusal_seen_ms: Some(ms(x.at_us as i64 - t0 as i64)),
                        last_accept_ms: None,
                        reason: x.reason.clone(),
                    });
                }
            }
        }
        std::thread::sleep(Duration::from_millis(5));
    }
    // A few more probes after the last refusal, so "nothing accepted after" is observed, not assumed.
    std::thread::sleep(Duration::from_millis(300));

    let probes = sim.probes_since(t0);
    let stale_at = sim.stale_at_us(f);
    let mut cells = Vec::new();
    for i in 0..n {
        let mine: Vec<&Probe> = probes.iter().filter(|x| x.cell == i && x.key == KEY_A).collect();
        let first_ref = mine.iter().filter(|x| !x.ok).map(|x| x.at_us).min();
        let last_acc = mine.iter().filter(|x| x.ok).map(|x| x.at_us).max();
        let refuses_at = if i == f { stale_at.unwrap_or(i64::MAX) } else { sim.learned_a_us(i).map(|u| u as i64).unwrap_or(i64::MAX) };
        let reason = mine.iter().filter(|x| !x.ok).min_by_key(|x| x.at_us).map(|x| x.reason.clone()).unwrap_or_default();
        let r = CellResult {
            cell: sim.cells[i].name.clone(),
            partitioned: i == f,
            refuses_after_ms: ms(refuses_at - t0 as i64),
            first_refusal_seen_ms: first_ref.map(|u| ms(u as i64 - t0 as i64)),
            last_accept_ms: last_acc.map(|u| ms(u as i64 - t0 as i64)),
            reason,
        };
        if first_ref.is_none() {
            violations.push(format!("{}: never refused key A", r.cell));
        }
        if let Some(a) = last_acc {
            if a as i64 > refuses_at {
                violations.push(format!("{}: accepted key A at {} ms, after it should refuse ({} ms)", r.cell, ms(a as i64 - t0 as i64), r.refuses_after_ms));
            }
        }
        if i == f {
            if r.refuses_after_ms > bound_ms as f64 {
                violations.push(format!("{}: refuses only after {} ms, bound {} ms", r.cell, r.refuses_after_ms, bound_ms));
            }
        } else if r.refuses_after_ms > prop_bound_ms as f64 {
            violations.push(format!("{}: learned the revocation after {} ms, propagation bound {} ms", r.cell, r.refuses_after_ms, prop_bound_ms));
        }
        cells.push(r);
    }
    // The CI rule: no cell accepts key A after max(propagation bound, freshness bound).
    let limit = prop_bound_ms.max(bound_ms) as f64;
    for x in probes.iter().filter(|x| x.key == KEY_A && x.ok) {
        let t = ms(x.at_us as i64 - t0 as i64);
        if t > limit {
            violations.push(format!("{}: accepted key A {} ms after the revoke (limit {limit} ms)", sim.cells[x.cell].name, t));
        }
    }
    // The stale cell refuses everything: key B too, once the bound has passed.
    let b_after: Vec<&Probe> =
        probes.iter().filter(|x| x.cell == f && x.key == KEY_B && stale_at.is_some_and(|s| x.at_us as i64 >= s)).collect();
    let stale_refuses_other_key = !b_after.is_empty() && b_after.iter().all(|x| !x.ok);
    let stale_reason = b_after.first().map(|x| x.reason.clone()).unwrap_or_default();
    if !stale_refuses_other_key {
        violations.push("partitioned cell did not refuse key B after its bound".into());
    }

    // 3. Heal: the cell syncs, then refuses key A as revoked and accepts key B again.
    sim.set_partition(f, false);
    let t_heal = now_us();
    let synced = sim.wait_until(Duration::from_secs(5), |s| s.cells[f].state.lock().unwrap().fresh(crate::clock::unix_ms()).is_ok());
    let heal_sync_ms = synced.then(|| ms(now_us() as i64 - t_heal as i64));
    let t_sync = now_us();
    sim.wait_until(Duration::from_secs(3), |s| {
        let p = s.probes_since(t_sync);
        p.iter().any(|x| x.cell == f && x.key == KEY_A) && p.iter().any(|x| x.cell == f && x.key == KEY_B)
    });
    let p = sim.probes_since(t_sync);
    let after_heal_a = p.iter().find(|x| x.cell == f && x.key == KEY_A).map(|x| if x.ok { "accepted".into() } else { x.reason.clone() }).unwrap_or_default();
    let after_heal_b_accepted = p.iter().any(|x| x.cell == f && x.key == KEY_B && x.ok);
    if !after_heal_a.contains("revoked") {
        violations.push(format!("after healing, key A at the partitioned cell: {after_heal_a:?}, want a revoked refusal"));
    }
    if !after_heal_b_accepted {
        violations.push("after healing, the partitioned cell did not accept key B".into());
    }
    sim.stop();
    Ok(Trial {
        run,
        bound_ms,
        propagation_bound_ms: prop_bound_ms,
        cells,
        stale_refuses_other_key,
        stale_reason,
        heal_sync_ms,
        after_heal_a,
        after_heal_b_accepted,
        outputs,
        violations,
    })
}
