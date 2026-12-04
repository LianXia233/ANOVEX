//! ANOVEX WebUI WebSocket protocol: in-band auth, topic subscription and snapshot push.
//!
//! Wire format (all JSON text frames):
//!   client -> server: {"type":"hello","protocol":1,"capabilities":[...],"client":"webui"}
//!                     {"type":"auth","secret":"..."}
//!                     {"type":"subscribe","topics":["status","proxies",...]}
//!                     {"type":"ping","ts":...} / {"type":"pong","ts":...}
//!   server -> client: {"type":"hello","data":{"protocol":1,"server":{"bootId":...},"authRequired":bool}}
//!                     {"type":"auth.required"} / {"type":"subscribed","topics":[...]}
//!                     {"type":"snapshot","data":{...}} / {"type":"status","data":{...}}
//!                     {"type":"traffic","data":{...}} / {"type":"connections","data":[...]}
//!                     {"type":"ping"|"pong","ts":...} / {"type":"error","message":...}

use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;

static ACTIVE_CLIENTS: AtomicUsize = AtomicUsize::new(0);
static MESSAGES_SENT: AtomicU64 = AtomicU64::new(0);

pub fn stats() -> Value {
    json!({
        "activeClients": ACTIVE_CLIENTS.load(Ordering::Relaxed),
        "messagesSent": MESSAGES_SENT.load(Ordering::Relaxed),
    })
}

use axum::extract::ws::{Message, WebSocket, WebSocketUpgrade};
use axum::extract::State;
use axum::response::Response;
use futures::SinkExt;
use serde_json::{json, Value};

use super::{logbuf, proxy_groups, resolved_host, status_snapshot, traffic_snapshot, ClashState};

fn close_frame(code: u16, reason: &str) -> Message {
    Message::Close(Some(axum::extract::ws::CloseFrame {
        code,
        reason: reason.into(),
    }))
}

pub async fn websocket(State(state): State<Arc<ClashState>>, ws: WebSocketUpgrade) -> Response {
    ws.on_upgrade(move |socket| async move {
        ACTIVE_CLIENTS.fetch_add(1, Ordering::Relaxed);
        handle_socket(socket, state).await;
        ACTIVE_CLIENTS.fetch_sub(1, Ordering::Relaxed);
    })
}

async fn handle_socket(mut socket: WebSocket, state: Arc<ClashState>) {
    // Stable per-process boot id derived from the start timestamp.
    let boot_id = format!(
        "{:x}",
        state
            .started_at
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos()
    );

    let auth_required = state.auth.is_required();
    let hello = json!({
        "type": "hello",
        "data": {
            "protocol": 1,
            "server": {"bootId": boot_id},
            "authRequired": auth_required,
            "capabilities": super::capabilities::capabilities(true),
        }
    });
    if send_json(&mut socket, &hello).await.is_err() {
        return;
    }
    if auth_required
        && send_json(&mut socket, &json!({"type": "auth.required"}))
            .await
            .is_err()
    {
        return;
    }

    let mut authenticated = !auth_required;
    let mut topics: Vec<String> = Vec::new();
    let mut seq: u64 = 0;
    let mut last_log_seq: u64 = 0;
    let mut ticker = tokio::time::interval(Duration::from_secs(2));
    ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);

    loop {
        tokio::select! {
            _ = state.shutdown.cancelled() => break,
            _ = ticker.tick() => {
                if !authenticated || topics.is_empty() {
                    continue;
                }
                if push_topics(&mut socket, &state, &topics, &mut seq, &mut last_log_seq, &boot_id).await.is_err() {
                    break;
                }
            }
            msg = socket.recv() => {
                let Some(Ok(msg)) = msg else { break };
                let text = match msg {
                    Message::Text(t) => t,
                    Message::Ping(data) => { let _ = socket.send(Message::Pong(data)).await; continue; }
                    Message::Pong(_) => continue,
                    Message::Close(_) => break,
                    Message::Binary(_) => continue,
                };
                let Ok(frame) = serde_json::from_str::<Value>(&text) else {
                    let _ = send_json(&mut socket, &json!({"type":"protocol.error","message":"invalid JSON"})).await;
                    let _ = socket.send(close_frame(4400, "protocol error")).await;
                    break;
                };
                let typ = frame.get("type").and_then(|v| v.as_str()).unwrap_or("");
                match typ {
                    "hello" => { /* already greeted; idempotent */ }
                    "auth" => {
                        let secret = frame.get("secret").and_then(|v| v.as_str()).unwrap_or("");
                        if state.auth.check(secret) {
                            authenticated = true;
                            let _ = send_json(&mut socket, &json!({"type":"authenticated"})).await;
                        } else {
                            let _ = send_json(&mut socket, &json!({"type":"error","message":"unauthorized"})).await;
                            let _ = socket.send(close_frame(4401, "unauthorized")).await;
                            break;
                        }
                    }
                    "subscribe" => {
                        if !authenticated {
                            continue;
                        }
                        if let Some(arr) = frame.get("topics").and_then(|v| v.as_array()) {
                            for t in arr {
                                if let Some(name) = t.as_str() {
                                    if !topics.iter().any(|x| x == name) {
                                        topics.push(name.to_string());
                                    }
                                }
                            }
                        }
                        let _ = send_json(&mut socket, &json!({"type":"subscribed","topics":topics})).await;
                        // Immediate snapshot on subscription, as the WebUI expects.
                        if push_topics(&mut socket, &state, &topics, &mut seq, &mut last_log_seq, &boot_id).await.is_err() {
                            break;
                        }
                    }
                    "unsubscribe" => {
                        if let Some(arr) = frame.get("topics").and_then(|v| v.as_array()) {
                            let remove: Vec<String> = arr.iter().filter_map(|v| v.as_str().map(String::from)).collect();
                            topics.retain(|t| !remove.contains(t));
                        }
                        let _ = send_json(&mut socket, &json!({"type":"unsubscribed","topics":topics})).await;
                    }
                    "ping" => {
                        let ts = frame.get("ts").cloned().unwrap_or(json!(0));
                        let _ = send_json(&mut socket, &json!({"type":"pong","ts":ts})).await;
                    }
                    "pong" | "ack" => {}
                    "sync" => {
                        if authenticated && push_topics(&mut socket, &state, &topics, &mut seq, &mut last_log_seq, &boot_id).await.is_err() {
                            break;
                        }
                    }
                    _ => {
                        let _ = send_json(&mut socket, &json!({"type":"error","message":format!("unknown type `{typ}`")})).await;
                    }
                }
            }
        }
    }
    let _ = socket.close().await;
}

async fn push_topics(
    socket: &mut WebSocket,
    state: &Arc<ClashState>,
    topics: &[String],
    seq: &mut u64,
    last_log_seq: &mut u64,
    boot_id: &str,
) -> Result<(), ()> {
    super::webui_ext::kick_ip_refresh(state);
    if topics.iter().any(|t| t == "status") {
        let status = status_snapshot(state);
        let frame = json!({
            "type": "status",
            "data": status,
            "sequence": *seq,
            "topicSequence": *seq,
        });
        send_json(socket, &frame).await.map_err(|_| ())?;
    }
    if topics.iter().any(|t| t == "traffic") {
        let frame = json!({
            "type": "traffic",
            "data": traffic_snapshot(state),
            "sequence": *seq,
        });
        send_json(socket, &frame).await.map_err(|_| ())?;
    }
    if topics.iter().any(|t| t == "proxies") {
        let frame = json!({
            "type": "proxies",
            "data": proxy_groups(state),
            "sequence": *seq,
        });
        send_json(socket, &frame).await.map_err(|_| ())?;
    }
    if topics.iter().any(|t| t == "connections") {
        let views = state.connections.views();
        let data: Vec<Value> = views
            .iter()
            .map(|v| {
                json!({
                    "id": v.id,
                    "host": resolved_host(state, v),
                    "port": v.metadata.destination_port,
                    "rule": v.rule,
                    "chain": v.chains,
                    "source": format!("{}:{}", v.metadata.source_ip, v.metadata.source_port),
                    "up": v.upload,
                    "down": v.download,
                    "network": v.metadata.network,
                })
            })
            .collect();
        let frame = json!({
            "type": "connections",
            "data": data,
            "sequence": *seq,
        });
        send_json(socket, &frame).await.map_err(|_| ())?;
    }
    if topics.iter().any(|t| t == "logs") {
        let (lines, last) = logbuf::since_seq(*last_log_seq, 300);
        if !lines.is_empty() {
            *last_log_seq = last;
            let frame = json!({
                "type": "logs.append",
                "data": {"lines": lines, "supported": true},
                "sequence": *seq,
            });
            send_json(socket, &frame).await.map_err(|_| ())?;
        }
    }
    if topics.iter().any(|t| t == "tasks") {
        let now = super::tasks::unix_now();
        for task in state.tasks.list() {
            if task.state != "running" && now.saturating_sub(task.updated) > 10 {
                continue;
            }
            let frame = json!({
                "type": "task",
                "data": task.to_json(),
                "sequence": *seq,
            });
            send_json(socket, &frame).await.map_err(|_| ())?;
        }
    }
    let _ = boot_id;
    *seq = seq.wrapping_add(1);
    Ok(())
}

async fn send_json(socket: &mut WebSocket, value: &Value) -> Result<(), axum::Error> {
    let text = value.to_string();
    let res = socket.send(Message::Text(text.into())).await;
    if res.is_ok() {
        MESSAGES_SENT.fetch_add(1, Ordering::Relaxed);
    }
    res
}
