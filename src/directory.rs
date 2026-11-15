//! Optional: list the six cells in a ce-net directory and find them there.
//!
//! With `--directory http://127.0.0.1:7878/mcp` (ce-net-local-dev-sim running locally), every cell
//! is published with `app_publish` and the caller finds the cells with `apps_search` instead of
//! being handed their addresses. Plain HTTP/1.1 over a std TcpStream; loopback only.
use serde_json::{json, Value};
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::time::Duration;

fn post(url: &str, bearer: Option<&str>, body: &Value) -> Result<Value, String> {
    let rest = url.strip_prefix("http://").ok_or("directory url must be http:// on loopback")?;
    let (hostport, path) = rest.split_once('/').map(|(h, p)| (h, format!("/{p}"))).unwrap_or((rest, "/".into()));
    if !(hostport.starts_with("127.0.0.1") || hostport.starts_with("localhost")) {
        return Err("the directory client only talks to a local mock (127.0.0.1 or localhost)".into());
    }
    let mut s = TcpStream::connect(hostport).map_err(|e| format!("connect {hostport}: {e}"))?;
    s.set_read_timeout(Some(Duration::from_secs(10))).ok();
    let b = body.to_string();
    let auth = bearer.map(|k| format!("Authorization: Bearer {k}\r\n")).unwrap_or_default();
    write!(
        s,
        "POST {path} HTTP/1.1\r\nHost: {hostport}\r\nContent-Type: application/json\r\n{auth}Content-Length: {}\r\nConnection: close\r\n\r\n{b}",
        b.len()
    )
    .map_err(|e| e.to_string())?;
    let mut out = String::new();
    s.read_to_string(&mut out).map_err(|e| e.to_string())?;
    let (_, json_body) = out.split_once("\r\n\r\n").ok_or("no HTTP body")?;
    serde_json::from_str(json_body.trim()).map_err(|e| format!("directory answered non-JSON: {e}"))
}

fn tool(url: &str, key: Option<&str>, name: &str, args: Value) -> Result<Value, String> {
    let v = post(url, key, &json!({"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":name,"arguments":args}}))?;
    if let Some(e) = v.get("error") {
        return Err(format!("{name}: {e}"));
    }
    let r = &v["result"];
    if r.get("isError").and_then(Value::as_bool) == Some(true) {
        return Err(format!("{name}: {}", r["content"]));
    }
    Ok(r["structuredContent"].clone())
}

/// Publish every cell as `revoke-<run>-<cell>`, then find each one again by searching.
/// Returns the addresses in the same order as `cells`.
pub fn publish_and_find(url: &str, run_tag: &str, cells: &[(String, SocketAddr)]) -> Result<Vec<SocketAddr>, String> {
    let joined = tool(url, None, "agent_join", json!({"name":"revoke-everywhere","about":"six revocable sample cells"}))?;
    let key = joined["key"].as_str().ok_or("agent_join gave no key")?.to_string();
    for (name, addr) in cells {
        let listing = format!("revoke-{run_tag}-{name}");
        tool(
            url,
            Some(&key),
            "app_publish",
            json!({"name": listing, "url": format!("http://{addr}"), "what": format!("{name}: a hello-cell behind a revocation gate (UDP on this port)"), "kind": "ce-cell-udp"}),
        )?;
    }
    let found = tool(url, None, "apps_search", json!({"q": format!("revoke-{run_tag}")}))?;
    let text = found.to_string();
    let mut out = Vec::new();
    for (name, _) in cells {
        let listing = format!("revoke-{run_tag}-{name}");
        let apps = found.get("apps").and_then(Value::as_array).cloned().unwrap_or_default();
        let hit = apps
            .iter()
            .find(|a| a["name"].as_str() == Some(listing.as_str()))
            .and_then(|a| a["url"].as_str())
            .ok_or_else(|| format!("apps_search did not return {listing}: {text}"))?;
        let addr: SocketAddr = hit.trim_start_matches("http://").trim_end_matches('/').parse().map_err(|e| format!("{hit}: {e}"))?;
        out.push(addr);
    }
    Ok(out)
}
