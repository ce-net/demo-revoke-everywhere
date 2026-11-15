//! Putting the cells on the wire: one UDP socket per cell on 127.0.0.1, real packets between them.
//!
//! Gossip (revoke.sync): a cell that receives a new entry forwards it to 2 random peers; every
//! 200 ms each cell sends a random peer its `have` and its head (anti-entropy), and the peer
//! answers with whatever is missing. The publisher (revoke.publish) pushes a new entry to 2 random
//! cells, announces a new signed head to every cell, and re-signs a head every second.
//!
//! A partitioned cell drops every sync packet in both directions. It still answers calls: it is cut
//! off from the revocation feed, not from its callers.
use crate::cells::CellCmd;
use crate::clock::{now_us, unix_ms_at, Rng};
use crate::gate::decide;
use crate::publish::Publisher;
use crate::sync::SyncState;
use crate::wire::{dec, enc, Call, Msg, Reply};
use ce_net_proto::{Identity, NodeId};
use std::net::{SocketAddr, UdpSocket};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{Receiver, Sender};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

pub const FANOUT: usize = 2;
pub const ANTI_ENTROPY: Duration = Duration::from_millis(200);

#[derive(Default, Clone, Debug)]
pub struct CellStats {
    pub accepts: u64,
    pub refusals: u64,
}

/// A running cell, as the rest of the program sees it.
pub struct CellNode {
    pub name: String,
    pub id: NodeId,
    pub addr: SocketAddr,
    pub state: Arc<Mutex<SyncState>>,
    pub partitioned: Arc<AtomicBool>,
    pub stats: Arc<Mutex<CellStats>>,
}

fn send(sock: &UdpSocket, to: SocketAddr, m: &Msg) {
    let _ = sock.send_to(&enc(m), to);
}

fn pick(rng: &mut Rng, peers: &[SocketAddr], n: usize) -> Vec<SocketAddr> {
    let mut v = peers.to_vec();
    let mut out = Vec::new();
    while !v.is_empty() && out.len() < n {
        out.push(v.swap_remove(rng.below(v.len())));
    }
    out
}

/// Run one cell until `stop`. `peers` are the other cells plus the publisher.
#[allow(clippy::too_many_arguments)]
pub fn run_cell(
    sock: UdpSocket,
    name: String,
    me: Identity,
    cmd: CellCmd,
    peers: Vec<SocketAddr>,
    state: Arc<Mutex<SyncState>>,
    partitioned: Arc<AtomicBool>,
    stats: Arc<Mutex<CellStats>>,
    stop: Arc<AtomicBool>,
) {
    let my_id = me.node_id();
    let mut rng = Rng::new();
    let mut buf = vec![0u8; 65_536];
    let mut last_ae = Instant::now() - ANTI_ENTROPY;
    let _ = sock.set_read_timeout(Some(Duration::from_millis(10)));
    while !stop.load(Ordering::Relaxed) {
        if let Ok((n, from)) = sock.recv_from(&mut buf) {
            let cut = partitioned.load(Ordering::Relaxed);
            match dec(&buf[..n]) {
                Some(Msg::Entry(e)) if !cut => {
                    let new = state.lock().unwrap().on_entry(e.clone());
                    if new {
                        for p in pick(&mut rng, &peers, FANOUT) {
                            send(&sock, p, &Msg::Entry(e.clone()));
                        }
                    }
                }
                Some(Msg::Head(h)) if !cut => {
                    let (need, have) = {
                        let mut s = state.lock().unwrap();
                        (s.on_head(h), s.have())
                    };
                    if need {
                        send(&sock, from, &Msg::Want { have });
                    }
                }
                Some(Msg::Want { have }) if !cut => {
                    let (es, head) = {
                        let s = state.lock().unwrap();
                        (s.entries_after(have), s.head().cloned())
                    };
                    for e in es {
                        send(&sock, from, &Msg::Entry(e));
                    }
                    if let Some(h) = head {
                        send(&sock, from, &Msg::Head(h));
                    }
                }
                Some(Msg::Call(c)) => {
                    // One instant for both the decision and its timestamp.
                    let at_us = now_us();
                    let verdict = decide(&state.lock().unwrap(), &my_id, &c, unix_ms_at(at_us));
                    match verdict {
                        Err(reason) => {
                            stats.lock().unwrap().refusals += 1;
                            let r = Reply { id: c.id, cell: name.clone(), ok: false, reason, output: String::new(), at_us };
                            send(&sock, from, &Msg::Reply(r));
                        }
                        Ok(()) => {
                            stats.lock().unwrap().accepts += 1;
                            let (sock2, cmd2, name2) = (sock.try_clone().expect("clone socket"), cmd.clone(), name.clone());
                            std::thread::spawn(move || {
                                let (ok, reason, output) = match cmd2.run(&c.input) {
                                    Ok(o) => (true, "accepted".to_string(), o),
                                    Err(e) => (true, format!("accepted; cell failed: {e}"), String::new()),
                                };
                                send(&sock2, from, &Msg::Reply(Reply { id: c.id, cell: name2, ok, reason, output, at_us }));
                            });
                        }
                    }
                }
                _ => {}
            }
        }
        if last_ae.elapsed() >= ANTI_ENTROPY && !partitioned.load(Ordering::Relaxed) {
            last_ae = Instant::now();
            let (have, head) = {
                let s = state.lock().unwrap();
                (s.have(), s.head().cloned())
            };
            if let Some(p) = pick(&mut rng, &peers, 1).pop() {
                send(&sock, p, &Msg::Want { have });
                if let Some(h) = head {
                    send(&sock, p, &Msg::Head(h));
                }
            }
        }
    }
}

pub enum PubCmd {
    /// Revoke capability `nonce`; the reply is the process-clock instant (us) the entry was signed.
    Revoke { nonce: u64, reply: Sender<u64> },
}

/// Run the publisher until `stop`.
pub fn run_publisher(
    sock: UdpSocket,
    mut publisher: Publisher,
    cells: Vec<SocketAddr>,
    head_every: Duration,
    cmds: Receiver<PubCmd>,
    stop: Arc<AtomicBool>,
) {
    let mut rng = Rng::new();
    let mut buf = vec![0u8; 65_536];
    let mut last_head = Instant::now() - head_every;
    let _ = sock.set_read_timeout(Some(Duration::from_millis(5)));
    while !stop.load(Ordering::Relaxed) {
        while let Ok(cmd) = cmds.try_recv() {
            match cmd {
                PubCmd::Revoke { nonce, reply } => {
                    let e = publisher.revoke(nonce, 0);
                    let t0 = now_us();
                    for c in pick(&mut rng, &cells, FANOUT) {
                        send(&sock, c, &Msg::Entry(e.clone()));
                    }
                    let h = publisher.head();
                    for c in &cells {
                        send(&sock, *c, &Msg::Head(h.clone()));
                    }
                    last_head = Instant::now();
                    let _ = reply.send(t0);
                }
            }
        }
        if last_head.elapsed() >= head_every {
            last_head = Instant::now();
            let h = publisher.head();
            for c in &cells {
                send(&sock, *c, &Msg::Head(h.clone()));
            }
        }
        if let Ok((n, from)) = sock.recv_from(&mut buf) {
            if let Some(Msg::Want { have }) = dec(&buf[..n]) {
                for e in publisher.entries_after(have) {
                    send(&sock, from, &Msg::Entry(e));
                }
                send(&sock, from, &Msg::Head(publisher.head()));
            }
        }
    }
}

/// One observed answer from a cell.
#[derive(Clone, Debug)]
pub struct Probe {
    pub cell: usize,
    pub key: usize,
    pub ok: bool,
    pub reason: String,
    pub output: String,
    pub at_us: u64,
}

/// The caller: every `every`, sends one signed call per (cell, key) target and records the answers.
#[allow(clippy::too_many_arguments)]
pub fn run_prober(
    sock: UdpSocket,
    keys: Vec<(Identity, Vec<ce_net_proto::SignedCapability>)>,
    cells: Vec<(String, SocketAddr)>,
    targets: Arc<Mutex<Vec<(usize, usize)>>>,
    every: Duration,
    probes: Arc<Mutex<Vec<Probe>>>,
    stop: Arc<AtomicBool>,
) {
    let mut buf = vec![0u8; 65_536];
    let mut next_id: u64 = 1;
    let mut sent: std::collections::HashMap<u64, (usize, usize)> = Default::default();
    let mut last = Instant::now() - every;
    let _ = sock.set_read_timeout(Some(Duration::from_millis(2)));
    while !stop.load(Ordering::Relaxed) {
        if last.elapsed() >= every {
            last = Instant::now();
            for (cell, key) in targets.lock().unwrap().clone() {
                let (name, addr) = &cells[cell];
                let (k, chain) = &keys[key];
                let call = Call::sign(k, next_id, name, crate::cells::sample_input(name), chain.clone());
                sent.insert(next_id, (cell, key));
                next_id += 1;
                send(&sock, *addr, &Msg::Call(call));
            }
        }
        while let Ok((n, _)) = sock.recv_from(&mut buf) {
            if let Some(Msg::Reply(r)) = dec(&buf[..n]) {
                if let Some((cell, key)) = sent.remove(&r.id) {
                    probes.lock().unwrap().push(Probe { cell, key, ok: r.ok, reason: r.reason, output: r.output, at_us: r.at_us });
                }
            }
        }
    }
}
