//! Revoke once, refused everywhere.
//!
//!   cargo run -- grid                 the live page on http://127.0.0.1:8090/
//!   cargo run -- revoke               one timed run in the terminal
//!   cargo run --release -- bench      20 runs; writes results/runs.json and results/TIMING.md
//!   cargo run -- cell <name>          run one sample cell (one JSON line in, one out)
//!
//! Options: --bound-s N (freshness bound, default 30), --prop-ms N (propagation bound CI holds the
//! connected cells to, default 2000), --runs N, --out DIR, --port N,
//! --cell NAME=PATH (run PATH, any hello-cell-shaped binary, as cell NAME),
//! --directory URL (publish and find the cells in a ce-net directory such as ce-net-local-dev-sim).
use demo_revoke_everywhere::cells::{self, CellCmd};
use demo_revoke_everywhere::sim::{trial, CellResult, SimCfg, Trial};
use std::io::BufRead;
use std::path::PathBuf;

struct Opts {
    bound_ms: u64,
    prop_ms: u64,
    runs: usize,
    out: PathBuf,
    port: u16,
    cells: Vec<(String, CellCmd)>,
    directory: Option<String>,
}

fn parse(args: &[String]) -> Result<Opts, String> {
    let mut o = Opts {
        bound_ms: 30_000,
        prop_ms: 2_000,
        runs: 20,
        out: PathBuf::from("results"),
        port: 8090,
        cells: Vec::new(),
        directory: None,
    };
    let mut it = args.iter();
    while let Some(a) = it.next() {
        let mut val = || it.next().cloned().ok_or(format!("{a} needs a value"));
        match a.as_str() {
            "--bound-s" => o.bound_ms = (val()?.parse::<f64>().map_err(|e| e.to_string())? * 1000.0) as u64,
            "--prop-ms" => o.prop_ms = val()?.parse().map_err(|e| format!("--prop-ms: {e}"))?,
            "--runs" => o.runs = val()?.parse().map_err(|e| format!("--runs: {e}"))?,
            "--out" => o.out = PathBuf::from(val()?),
            "--port" => o.port = val()?.parse().map_err(|e| format!("--port: {e}"))?,
            "--directory" => o.directory = Some(val()?),
            "--cell" => {
                let v = val()?;
                let (name, path) = v.split_once('=').ok_or("--cell wants NAME=PATH")?;
                if !cells::SAMPLES.iter().any(|(n, _)| *n == name) {
                    return Err(format!("--cell: no sample cell named {name}"));
                }
                if !std::path::Path::new(path).is_file() {
                    return Err(format!("--cell {name}: {path} is not a file"));
                }
                o.cells.push((name.to_string(), CellCmd { program: PathBuf::from(path), args: vec![] }));
            }
            other => return Err(format!("unknown option {other}")),
        }
    }
    Ok(o)
}

fn cfg(o: &Opts) -> SimCfg {
    let exe = std::env::current_exe().expect("current exe");
    let mut c = SimCfg::new(&exe, o.bound_ms, &o.cells);
    c.directory = o.directory.clone();
    c
}

fn fmt_ms(v: Option<f64>) -> String {
    v.map(|x| format!("{x:.1}")).unwrap_or_else(|| "-".into())
}

fn print_trial(t: &Trial) {
    println!();
    println!("before the revoke, each cell answered:");
    for (c, o) in &t.outputs {
        println!("  {c:<12} {o}");
    }
    println!();
    println!("{:<12} {:>17} {:>15} {:>16}  reason", "cell", "refuses after ms", "first seen ms", "last accept ms");
    for c in &t.cells {
        let name = if c.partitioned { format!("{}*", c.cell) } else { c.cell.clone() };
        println!(
            "{:<12} {:>17.1} {:>15} {:>16}  {}",
            name,
            c.refuses_after_ms,
            fmt_ms(c.first_refusal_seen_ms),
            fmt_ms(c.last_accept_ms),
            c.reason
        );
    }
    println!("* cut off from the revocation feed; it fails closed when its {} s bound runs out", t.bound_ms / 1000);
    println!("stale cell, other (never revoked) key: {}", if t.stale_refuses_other_key { format!("refused ({})", t.stale_reason) } else { "NOT refused".into() });
    println!(
        "after reconnecting: synced in {} ms; revoked key: {}; other key: {}",
        fmt_ms(t.heal_sync_ms),
        t.after_heal_a,
        if t.after_heal_b_accepted { "accepted" } else { "NOT accepted" }
    );
}

fn pct(v: &mut [f64], p: f64) -> f64 {
    v.sort_by(|a, b| a.total_cmp(b));
    let i = ((v.len() as f64 - 1.0) * p).round() as usize;
    v[i]
}

fn timing_md(trials: &[Trial], o: &Opts) -> String {
    let mut s = String::new();
    s += "# Timing: revoke once, refused everywhere\n\n";
    s += &format!(
        "{} runs, six cells on 127.0.0.1 (one process, real UDP packets), freshness bound {} s, \
         propagation bound {} ms. `refuses after` is the moment each cell starts refusing the revoked key: when it \
         received the signed revocation, or, for the partitioned cell, when its newest signed head turned {} s old. \
         `last accept` is the latest call with the revoked key the cell accepted after the revoke (the caller \
         sends one signed call to every cell every 20 ms).\n\n",
        trials.len(),
        o.bound_ms / 1000,
        o.prop_ms,
        o.bound_ms / 1000
    );
    s += "| cell | refuses after, p50 ms | refuses after, max ms | first refusal seen, max ms | last accept, max ms |\n|---|---:|---:|---:|---:|\n";
    let n = trials[0].cells.len();
    for i in 0..n {
        let name = &trials[0].cells[i].cell;
        let part = trials[0].cells[i].partitioned;
        let mut r: Vec<f64> = trials.iter().map(|t| t.cells[i].refuses_after_ms).collect();
        let mut seen: Vec<f64> = trials.iter().filter_map(|t| t.cells[i].first_refusal_seen_ms).collect();
        let la: Vec<f64> = trials.iter().filter_map(|t| t.cells[i].last_accept_ms).collect();
        let p50 = pct(&mut r, 0.5);
        let max = pct(&mut r, 1.0);
        let seen_max = if seen.is_empty() { f64::NAN } else { pct(&mut seen, 1.0) };
        let la_max = la.iter().cloned().fold(f64::NAN, f64::max);
        s += &format!(
            "| {}{} | {:.1} | {:.1} | {:.1} | {} |\n",
            name,
            if part { " (partitioned)" } else { "" },
            p50,
            max,
            seen_max,
            if la_max.is_nan() { "none".to_string() } else { format!("{la_max:.1}") }
        );
    }
    let viol: usize = trials.iter().map(|t| t.violations.len()).sum();
    let stale_b = trials.iter().filter(|t| t.stale_refuses_other_key).count();
    let heal_ok = trials.iter().filter(|t| t.after_heal_a.contains("revoked") && t.after_heal_b_accepted).count();
    let mut heal: Vec<f64> = trials.iter().filter_map(|t| t.heal_sync_ms).collect();
    s += &format!(
        "\nPartitioned cell, once its bound ran out: refused the other, never-revoked key too in {stale_b} of {} runs \
         (fails closed, refuses everything).\nAfter reconnecting it synced in p50 {:.1} ms, max {:.1} ms, then refused \
         the revoked key as revoked and accepted the other key again in {heal_ok} of {} runs.\n\n",
        trials.len(),
        if heal.is_empty() { f64::NAN } else { pct(&mut heal, 0.5) },
        if heal.is_empty() { f64::NAN } else { pct(&mut heal, 1.0) },
        trials.len()
    );
    s += &format!(
        "Rule checked on every run: no cell accepts the revoked key after max(propagation bound, freshness bound) = {} ms; \
         a connected cell refuses within {} ms; the partitioned cell refuses within {} ms. Violations: {viol}.\n",
        o.prop_ms.max(o.bound_ms),
        o.prop_ms,
        o.bound_ms
    );
    s
}

fn run_one(o: &Opts) -> Result<Trial, String> {
    let c = cfg(o);
    println!(
        "six cells accept one delegated key. freshness bound {} s: a cell with no signed head for {} s refuses everything.",
        o.bound_ms / 1000,
        o.bound_ms / 1000
    );
    println!("{} is cut off from the revocation feed just before the revoke.", c.cells[c.partitioned].0);
    println!("syncing, then revoking...");
    let t = trial(c, 1, o.prop_ms, |r: &CellResult| {
        println!("  refused  {:<12} {:>9.1} ms after the revoke  ({})", r.cell, r.refuses_after_ms, r.reason);
    })
    .map_err(|e| e.to_string())?;
    print_trial(&t);
    Ok(t)
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let cmd = args.first().map(String::as_str).unwrap_or("grid");
    if cmd == "cell" {
        let name = args.get(1).cloned().unwrap_or_default();
        let mut line = String::new();
        std::io::stdin().lock().read_line(&mut line).expect("read stdin");
        println!("{}", cells::handle(&name, &line));
        return;
    }
    let o = match parse(args.get(1..).unwrap_or(&[])) {
        Ok(o) => o,
        Err(e) => {
            eprintln!("error: {e}");
            std::process::exit(2);
        }
    };
    let code = match cmd {
        "grid" => {
            let mut c = cfg(&o);
            c.probe_ms = 50;
            demo_revoke_everywhere::grid::serve(c, o.port).map(|_| 0).unwrap_or_else(|e| {
                eprintln!("error: {e}");
                1
            })
        }
        "revoke" => match run_one(&o) {
            Ok(t) if t.violations.is_empty() => {
                println!("\nOK: no cell accepted the revoked key after its bound.");
                0
            }
            Ok(t) => {
                for v in &t.violations {
                    eprintln!("VIOLATION: {v}");
                }
                1
            }
            Err(e) => {
                eprintln!("error: {e}");
                1
            }
        },
        "bench" => {
            let mut trials = Vec::new();
            for run in 1..=o.runs {
                let t = match trial(cfg(&o), run, o.prop_ms, |_| {}) {
                    Ok(t) => t,
                    Err(e) => {
                        eprintln!("error: {e}");
                        std::process::exit(1);
                    }
                };
                let worst = t.cells.iter().filter(|c| !c.partitioned).map(|c| c.refuses_after_ms).fold(0.0, f64::max);
                let part = t.cells.iter().find(|c| c.partitioned).map(|c| c.refuses_after_ms).unwrap_or(f64::NAN);
                println!(
                    "run {run:>2}/{}: connected cells refuse by {worst:.1} ms, partitioned at {part:.1} ms, violations {}",
                    o.runs,
                    t.violations.len()
                );
                for v in &t.violations {
                    eprintln!("  VIOLATION: {v}");
                }
                trials.push(t);
            }
            std::fs::create_dir_all(&o.out).expect("create out dir");
            std::fs::write(o.out.join("runs.json"), serde_json::to_string_pretty(&trials).unwrap()).expect("write runs.json");
            let md = timing_md(&trials, &o);
            std::fs::write(o.out.join("TIMING.md"), &md).expect("write TIMING.md");
            println!("\n{md}");
            if trials.iter().all(|t| t.violations.is_empty()) {
                0
            } else {
                1
            }
        }
        other => {
            eprintln!("unknown command {other}; try: grid, revoke, bench, cell <name>");
            2
        }
    };
    std::process::exit(code);
}
