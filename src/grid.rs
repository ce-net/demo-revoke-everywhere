//! `cargo run -- grid`: the live page. A tiny HTTP server on 127.0.0.1 (std only).
//!
//! GET /        the page
//! GET /state   every cell's state as JSON
//! POST /revoke cut off the partitioned cell, then revoke the delegated key
//! POST /heal   reconnect the partitioned cell
//! POST /reset  a new owner, new keys, six fresh cells
use crate::clock::{now_us, unix_ms};
use crate::sim::{Sim, SimCfg, KEY_A, KEY_B};
use serde_json::{json, Value};
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::{Arc, Mutex};

const PAGE: &str = include_str!("../web/grid.html");
const TOKENS: &str = include_str!("../web/tokens.css");
const COMPONENTS: &str = include_str!("../web/components.css");

struct Grid {
    cfg: SimCfg,
    sim: Option<Sim>,
    first_refusal_ms: Vec<Option<f64>>,
}

impl Grid {
    fn start(cfg: SimCfg) -> std::io::Result<Grid> {
        let sim = Sim::start(cfg.clone())?;
        sim.targets.lock().unwrap().push((cfg.partitioned, KEY_B));
        Ok(Grid { first_refusal_ms: vec![None; cfg.cells.len()], cfg, sim: Some(sim) })
    }

    fn reset(&mut self) -> std::io::Result<()> {
        if let Some(s) = self.sim.take() {
            s.stop();
        }
        *self = Grid::start(self.cfg.clone())?;
        Ok(())
    }

    fn state(&mut self) -> Value {
        let sim = self.sim.as_ref().expect("sim running");
        let t0 = sim.revoked_at_us;
        let now = now_us();
        let mut probes = sim.probes.lock().unwrap();
        let mut cells = Vec::new();
        for (i, c) in sim.cells.iter().enumerate() {
            if let Some(t0) = t0 {
                if self.first_refusal_ms[i].is_none() {
                    if let Some(p) = probes.iter().find(|p| p.cell == i && p.key == KEY_A && !p.ok && p.at_us >= t0) {
                        self.first_refusal_ms[i] = Some(((p.at_us - t0) as f64 / 100.0).round() / 10.0);
                    }
                }
            }
            let last = probes.iter().rev().find(|p| p.cell == i && p.key == KEY_A);
            let other = probes.iter().rev().find(|p| p.cell == i && p.key == KEY_B);
            let status = match last {
                None => "waiting",
                Some(p) if p.ok => "accepting",
                Some(p) if p.reason.starts_with("stale") || p.reason.starts_with("not synced") => "stale",
                Some(_) => "refused",
            };
            let st = c.state.lock().unwrap();
            let stats = c.stats.lock().unwrap().clone();
            cells.push(json!({
                "name": c.name,
                "partitioned": c.partitioned.load(std::sync::atomic::Ordering::Relaxed),
                "status": status,
                "reason": last.map(|p| p.reason.clone()).unwrap_or_default(),
                "output": last.map(|p| p.output.clone()).unwrap_or_default(),
                "refused_ms": self.first_refusal_ms[i],
                "fresh_left_ms": st.fresh_left_ms(unix_ms()),
                "other_key": other.map(|p| if p.ok { "accepted".to_string() } else { p.reason.clone() }),
                "accepts": stats.accepts,
                "refusals": stats.refusals,
            }));
        }
        let keep = probes.len().saturating_sub(600);
        probes.drain(..keep);
        json!({
            "bound_ms": self.cfg.bound_ms,
            "probe_ms": self.cfg.probe_ms,
            "partitioned": self.cfg.cells[self.cfg.partitioned].0,
            "revoked": t0.is_some(),
            "since_ms": t0.map(|t| (now - t) as f64 / 1000.0),
            "cells": cells,
        })
    }
}

fn respond(mut s: &TcpStream, code: &str, ctype: &str, body: &str) {
    let _ = write!(
        s,
        "HTTP/1.1 {code}\r\nContent-Type: {ctype}\r\nContent-Length: {}\r\nCache-Control: no-store\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
}

fn handle(stream: TcpStream, grid: &Arc<Mutex<Grid>>) {
    let mut r = BufReader::new(&stream);
    let mut line = String::new();
    if r.read_line(&mut line).is_err() {
        return;
    }
    let mut len = 0usize;
    loop {
        let mut h = String::new();
        if r.read_line(&mut h).is_err() || h.trim().is_empty() {
            break;
        }
        if let Some(v) = h.to_ascii_lowercase().strip_prefix("content-length:") {
            len = v.trim().parse().unwrap_or(0);
        }
    }
    let mut body = vec![0u8; len.min(4096)];
    let _ = r.read_exact(&mut body);
    let mut parts = line.split_whitespace();
    let (method, path) = (parts.next().unwrap_or(""), parts.next().unwrap_or(""));
    let mut g = grid.lock().unwrap();
    match (method, path) {
        ("GET", "/") | ("GET", "/index.html") => respond(&stream, "200 OK", "text/html; charset=utf-8", PAGE),
        ("GET", "/tokens.css") => respond(&stream, "200 OK", "text/css", TOKENS),
        ("GET", "/components.css") => respond(&stream, "200 OK", "text/css", COMPONENTS),
        ("GET", "/runs.json") => match std::fs::read_to_string("results/runs.json") {
            Ok(b) => respond(&stream, "200 OK", "application/json", &b),
            Err(_) => respond(&stream, "404 Not Found", "text/plain", "no recorded runs yet: cargo run --release -- bench"),
        },
        ("GET", "/state") => respond(&stream, "200 OK", "application/json", &g.state().to_string()),
        ("POST", "/revoke") => {
            let f = g.cfg.partitioned;
            let sim = g.sim.as_mut().unwrap();
            if sim.revoked_at_us.is_none() {
                sim.set_partition(f, true);
                sim.revoke();
            }
            respond(&stream, "200 OK", "application/json", "{\"ok\":true}");
        }
        ("POST", "/heal") => {
            let f = g.cfg.partitioned;
            g.sim.as_ref().unwrap().set_partition(f, false);
            respond(&stream, "200 OK", "application/json", "{\"ok\":true}");
        }
        ("POST", "/reset") => match g.reset() {
            Ok(()) => respond(&stream, "200 OK", "application/json", "{\"ok\":true}"),
            Err(e) => respond(&stream, "500 Internal Server Error", "text/plain", &e.to_string()),
        },
        _ => respond(&stream, "404 Not Found", "text/plain", "not found"),
    }
}

pub fn serve(cfg: SimCfg, port: u16) -> std::io::Result<()> {
    let listener = TcpListener::bind(("127.0.0.1", port))?;
    let grid = Arc::new(Mutex::new(Grid::start(cfg.clone())?));
    println!("revoke grid: http://127.0.0.1:{}/", listener.local_addr()?.port());
    println!(
        "six cells accept one delegated key. freshness bound {} s; {} is cut off when you press revoke.",
        cfg.bound_ms / 1000,
        cfg.cells[cfg.partitioned].0
    );
    for s in listener.incoming().flatten() {
        let g = grid.clone();
        std::thread::spawn(move || handle(s, &g));
    }
    Ok(())
}
