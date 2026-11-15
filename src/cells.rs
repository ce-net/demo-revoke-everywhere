//! The six sample cells. Each one follows the ce-net-hello-cell-rust contract exactly: a program
//! that reads one JSON line on stdin and writes one JSON line on stdout, with the shape declared in
//! `cells/<name>/cell.toml`. The gate runs each accepted call as a fresh process, so any
//! hello-cell-shaped binary can be wrapped (`--cell hello.greet=path/to/cell`).
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::io::Write;
use std::path::PathBuf;
use std::process::{Command, Stdio};

/// (cell name, the input the demo's caller sends it).
pub const SAMPLES: [(&str, &str); 6] = [
    ("hello.greet", r#"{"name":"Ada"}"#),
    ("text.upper", r#"{"text":"revoke once"}"#),
    ("text.words", r#"{"text":"refused everywhere, fail closed"}"#),
    ("math.sum", r#"{"xs":[1,2,3,4]}"#),
    ("hash.sha256", r#"{"text":"ce-net"}"#),
    ("clock.now", r#"{}"#),
];

/// The cell that is cut off from the revocation feed in every run.
pub const PARTITIONED: &str = "clock.now";

pub fn sample_input(name: &str) -> &'static str {
    SAMPLES.iter().find(|(n, _)| *n == name).map(|(_, i)| *i).unwrap_or("{}")
}

fn err(e: impl std::fmt::Display) -> Value {
    json!({ "error": e.to_string() })
}

/// The built-in implementation of each sample cell: one JSON line in, one JSON line out.
pub fn handle(name: &str, line: &str) -> String {
    let v: Value = match serde_json::from_str(line) {
        Ok(v) => v,
        Err(e) => return err(format!("bad input: {e}")).to_string(),
    };
    let text = v.get("text").and_then(Value::as_str);
    let out = match name {
        "hello.greet" => match v.get("name").and_then(Value::as_str) {
            Some(n) if !n.trim().is_empty() => match v.get("lang").and_then(Value::as_str) {
                Some("sv") => json!({ "greeting": format!("Hej, {n}!") }),
                _ => json!({ "greeting": format!("Hello, {n}!") }),
            },
            Some(_) => err("name is empty"),
            None => err("bad input: missing field `name`"),
        },
        "text.upper" => text.map(|t| json!({ "text": t.to_uppercase() })).unwrap_or_else(|| err("bad input: missing `text`")),
        "text.words" => text
            .map(|t| json!({ "words": t.split_whitespace().count() }))
            .unwrap_or_else(|| err("bad input: missing `text`")),
        "math.sum" => match v.get("xs").and_then(Value::as_array) {
            Some(xs) if xs.iter().all(Value::is_number) => json!({ "sum": xs.iter().filter_map(Value::as_f64).sum::<f64>() }),
            _ => err("bad input: `xs` must be an array of numbers"),
        },
        "hash.sha256" => text
            .map(|t| {
                let h: String = Sha256::digest(t.as_bytes()).iter().map(|b| format!("{b:02x}")).collect();
                json!({ "sha256": h })
            })
            .unwrap_or_else(|| err("bad input: missing `text`")),
        "clock.now" => json!({ "unix_ms": crate::clock::unix_ms() }),
        other => err(format!("no such cell: {other}")),
    };
    out.to_string()
}

/// How the gate runs a cell: a program plus arguments; the call's input goes on stdin.
#[derive(Clone, Debug)]
pub struct CellCmd {
    pub program: PathBuf,
    pub args: Vec<String>,
}

impl CellCmd {
    /// The built-in cell `name`, run as `<exe> cell <name>`.
    pub fn builtin(exe: &std::path::Path, name: &str) -> CellCmd {
        CellCmd { program: exe.to_path_buf(), args: vec!["cell".into(), name.into()] }
    }

    /// Run once: write `input` as one line, read one line back.
    pub fn run(&self, input: &str) -> Result<String, String> {
        let mut child = Command::new(&self.program)
            .args(&self.args)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .map_err(|e| format!("spawn {}: {e}", self.program.display()))?;
        writeln!(child.stdin.take().ok_or("no stdin")?, "{input}").map_err(|e| e.to_string())?;
        let out = child.wait_with_output().map_err(|e| e.to_string())?;
        let s = String::from_utf8_lossy(&out.stdout).trim().to_string();
        if s.is_empty() {
            Err(format!("cell exited {} with no output", out.status))
        } else {
            Ok(s)
        }
    }
}
