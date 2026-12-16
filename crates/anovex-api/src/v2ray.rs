//! v2ray-compatible StatsService gRPC API (`experimental.v2ray_api`).
//!
//! Exposes the standard `v2ray.core.app.stats.command.StatsService` methods over HTTP/2 using
//! the workspace's existing `h2` stack, with a hand-written protobuf codec for the small set of
//! messages involved (no `prost`/`tonic`/`protoc` dependency):
//!
//! - `GetStats(GetStatsRequest{name, reset}) -> StatsResponse{stat}`
//! - `QueryStats(QueryStatsRequest{pattern, reset}) -> QueryStatsResponse{stat[]}`
//! - `ListStats(ListStatsRequest{}) -> ListStatsResponse{stat[]}`
//!
//! Wire framing follows gRPC: each message is `[compressed:u8][len:u32 BE][protobuf payload]`,
//! with `content-type: application/grpc` and a `grpc-status` trailer (0 = OK).
//!
//! Counters come from [`StatsRegistry`], which the connection data plane feeds with per-tag
//! `inbound>>>tag>>>traffic>>>uplink/downlink` and `outbound>>>tag>>>traffic>>>*` values.

use std::io;
use std::sync::Arc;

use anovex_common::stats_registry::{StatEntry, StatsRegistry};
use bytes::Bytes;
use h2::server::{Connection, SendResponse};
use h2::RecvStream;
use http::{header, Request, Response, StatusCode};
use tokio::net::TcpListener;
use tokio_util::sync::CancellationToken;

const STATS_SERVICE: &str = "v2ray.core.app.stats.command.StatsService";

/// StatsService requests only carry a counter name/pattern (a few hundred bytes). Reading an
/// unbounded HTTP/2 body let one connection pin memory indefinitely; cap the whole gRPC frame.
const MAX_GRPC_REQUEST_BYTES: usize = 64 * 1024;

// Protobuf field numbers for the v2ray stats command messages.
// Stat { string Name = 1; int64 Value = 2; }
// GetStatsRequest / QueryStatsRequest { string Name/Pattern = 1; bool Reset = 2; }
// StatsResponse { Stat Stat = 1; }
// ListStatsResponse / QueryStatsResponse { repeated Stat Stat = 1; }

/// Reads a base-128 varint, returning (value, bytes_consumed).
fn read_varint(buf: &[u8]) -> Result<(u64, usize), String> {
    let mut value = 0u64;
    let mut shift = 0;
    for (i, &byte) in buf.iter().enumerate() {
        if i >= 10 {
            return Err("varint too long".into());
        }
        value |= ((byte & 0x7f) as u64) << shift;
        if byte & 0x80 == 0 {
            return Ok((value, i + 1));
        }
        shift += 7;
    }
    Err("truncated varint".into())
}

fn write_varint(out: &mut Vec<u8>, mut value: u64) {
    while value >= 0x80 {
        out.push((value as u8) | 0x80);
        value >>= 7;
    }
    out.push(value as u8);
}

fn field_key(field: u32, wire: u32) -> u64 {
    ((field as u64) << 3) | wire as u64
}

/// Decodes `{ string name/pattern = 1; bool reset = 2; }` shared by Get/Query requests.
fn decode_name_reset(payload: &[u8]) -> Result<(String, bool), String> {
    let mut cursor = payload;
    let mut name = String::new();
    let mut reset = false;
    while !cursor.is_empty() {
        let (key, used) = read_varint(cursor)?;
        cursor = &cursor[used..];
        let field = key >> 3;
        let wire = key & 0x07;
        match (field, wire) {
            (1, 2) => {
                let (len, used) = read_varint(cursor)?;
                cursor = &cursor[used..];
                if len as usize > cursor.len() {
                    return Err("string field longer than payload".into());
                }
                name = String::from_utf8_lossy(&cursor[..len as usize]).into_owned();
                cursor = &cursor[len as usize..];
            }
            (2, 0) => {
                let (v, used) = read_varint(cursor)?;
                cursor = &cursor[used..];
                reset = v != 0;
            }
            _ => return Err(format!("unexpected field {field} wire {wire}")),
        }
    }
    Ok((name, reset))
}

/// Encodes `Stat { string Name = 1; int64 Value = 2; }`.
fn encode_stat(entry: &StatEntry) -> Vec<u8> {
    let mut out = Vec::with_capacity(entry.name.len() + 12);
    write_varint(&mut out, field_key(1, 2));
    write_varint(&mut out, entry.name.len() as u64);
    out.extend_from_slice(entry.name.as_bytes());
    write_varint(&mut out, field_key(2, 0));
    write_varint(&mut out, entry.value);
    out
}

/// Encodes `{ Stat Stat = 1; }` (StatsResponse) or `{ repeated Stat Stat = 1; }` (List/Query).
fn encode_stats_response(entries: &[StatEntry]) -> Vec<u8> {
    let mut out = Vec::new();
    for entry in entries {
        let stat = encode_stat(entry);
        write_varint(&mut out, field_key(1, 2));
        write_varint(&mut out, stat.len() as u64);
        out.extend_from_slice(&stat);
    }
    out
}

/// Splats a protobuf payload into a gRPC message frame.
fn grpc_frame(payload: &[u8]) -> Bytes {
    let mut frame = Vec::with_capacity(5 + payload.len());
    frame.push(0); // uncompressed
    frame.extend_from_slice(&(payload.len() as u32).to_be_bytes());
    frame.extend_from_slice(payload);
    Bytes::from(frame)
}

/// Extracts the protobuf payload from a gRPC message frame.
fn unwrap_grpc(frame: &[u8]) -> Result<&[u8], String> {
    if frame.len() < 5 {
        return Err("short gRPC frame".into());
    }
    if frame[0] != 0 {
        return Err("compressed gRPC frames are not supported".into());
    }
    let len = u32::from_be_bytes([frame[1], frame[2], frame[3], frame[4]]) as usize;
    if frame.len() < 5 + len {
        return Err("gRPC frame shorter than declared length".into());
    }
    Ok(&frame[5..5 + len])
}

/// Reads one complete gRPC request message from an h2 body stream, refusing bodies larger
/// than [`MAX_GRPC_REQUEST_BYTES`] while reading instead of after buffering everything.
async fn read_grpc_body(mut body: RecvStream) -> Result<Vec<u8>, String> {
    let mut frame = Vec::new();
    while let Some(chunk) = body.data().await {
        let chunk = chunk.map_err(|e| format!("h2 body: {e}"))?;
        if frame.len().saturating_add(chunk.len()) > MAX_GRPC_REQUEST_BYTES {
            return Err(format!(
                "gRPC request body exceeds {MAX_GRPC_REQUEST_BYTES} bytes"
            ));
        }
        frame.extend_from_slice(&chunk);
    }
    Ok(frame)
}

fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (x, y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

/// True when the request carries the configured secret (empty secret keeps the API open).
fn authorized(headers: &http::HeaderMap, secret: &str) -> bool {
    if secret.is_empty() {
        return true;
    }
    let token = headers
        .get("x-anovex-secret")
        .and_then(|v| v.to_str().ok())
        .or_else(|| {
            headers
                .get(http::header::AUTHORIZATION)
                .and_then(|v| v.to_str().ok())
                .and_then(|v| v.strip_prefix("Bearer "))
        })
        .unwrap_or("");
    constant_time_eq(token.as_bytes(), secret.as_bytes())
}

/// Dispatches one StatsService RPC; returns the protobuf payload of the response.
fn dispatch(method: &str, payload: &[u8], stats: &StatsRegistry) -> Result<Vec<u8>, String> {
    match method {
        "GetStats" => {
            let (name, reset) = decode_name_reset(payload)?;
            let value = stats.get(&name, reset);
            Ok(encode_stats_response(&[StatEntry { name, value }]))
        }
        "QueryStats" => {
            let (pattern, reset) = decode_name_reset(payload)?;
            let entries = stats.query(&pattern, reset)?;
            Ok(encode_stats_response(&entries))
        }
        "ListStats" => {
            // No fields in ListStatsRequest; ignore a (malformed) non-empty body.
            Ok(encode_stats_response(&stats.list(false)))
        }
        other => Err(format!("unknown StatsService method `{other}`")),
    }
}

/// Sends a gRPC response with trailer status 0, or a status trailer on error.
fn send_response(
    respond: &mut SendResponse<Bytes>,
    payload: Result<Vec<u8>, String>,
) -> Result<(), h2::Error> {
    let (status, bytes) = match payload {
        Ok(payload) => ("0", grpc_frame(&payload)),
        Err(message) => {
            tracing::debug!(%message, "v2ray stats rpc failed");
            ("2", Bytes::new())
        }
    };
    let response = Response::builder()
        .status(StatusCode::OK)
        .header(header::CONTENT_TYPE, "application/grpc")
        .body(())
        .expect("static response headers are valid");
    let mut send = respond.send_response(response, false)?;
    if !bytes.is_empty() {
        send.send_data(bytes, false)?;
    }
    let mut trailers = http::HeaderMap::new();
    trailers.insert(
        "grpc-status",
        status
            .parse()
            .expect("numeric grpc-status is a valid header"),
    );
    send.send_trailers(trailers)
}

/// Serves the v2ray StatsService on `listener` until `cancel` is triggered. A non-empty
/// `secret` requires `authorization: Bearer <secret>` or `x-anovex-secret` on every RPC.
pub async fn serve_v2ray(
    listener: TcpListener,
    stats: Arc<StatsRegistry>,
    secret: String,
    cancel: CancellationToken,
) -> Result<(), io::Error> {
    let secret = Arc::new(secret);
    loop {
        tokio::select! {
            _ = cancel.cancelled() => return Ok(()),
            accepted = listener.accept() => {
                let (stream, _peer) = accepted?;
                let stats = Arc::clone(&stats);
                let secret = Arc::clone(&secret);
                tokio::spawn(async move {
                    if let Err(e) = serve_connection(stream, stats, secret).await {
                        tracing::debug!(error = %e, "v2ray gRPC connection ended");
                    }
                });
            }
        }
    }
}

async fn serve_connection(
    stream: tokio::net::TcpStream,
    stats: Arc<StatsRegistry>,
    secret: Arc<String>,
) -> Result<(), String> {
    let mut connection: Connection<tokio::net::TcpStream, Bytes> = h2::server::handshake(stream)
        .await
        .map_err(|e| e.to_string())?;
    while let Some(result) = connection.accept().await {
        let (request, mut respond): (Request<RecvStream>, SendResponse<Bytes>) =
            result.map_err(|e| e.to_string())?;
        let stats = Arc::clone(&stats);
        let secret = Arc::clone(&secret);
        tokio::spawn(async move {
            if let Err(e) = handle_request(request, &mut respond, &stats, &secret).await {
                tracing::debug!(error = %e, "v2ray stats request failed");
            }
        });
    }
    Ok(())
}

async fn handle_request(
    request: Request<RecvStream>,
    respond: &mut SendResponse<Bytes>,
    stats: &StatsRegistry,
    secret: &str,
) -> Result<(), String> {
    let (parts, body) = request.into_parts();
    if !authorized(&parts.headers, secret) {
        let mut trailers = http::HeaderMap::new();
        trailers.insert("grpc-status", http::HeaderValue::from_static("16")); // UNAUTHENTICATED
        trailers.insert(
            "grpc-message",
            http::HeaderValue::from_static("unauthenticated"),
        );
        let response = Response::builder()
            .status(StatusCode::OK)
            .header(header::CONTENT_TYPE, "application/grpc")
            .body(())
            .expect("static response headers are valid");
        let mut send = respond
            .send_response(response, false)
            .map_err(|e| e.to_string())?;
        send.send_trailers(trailers).map_err(|e| e.to_string())?;
        return Ok(());
    }
    let path = parts.uri.path().to_string();
    let expected_prefix = format!("/{STATS_SERVICE}/");
    let method = path
        .strip_prefix(&expected_prefix)
        .ok_or_else(|| format!("unexpected gRPC path `{path}`"))?;
    if parts.method != http::Method::POST {
        return Err("StatsService expects POST".into());
    }
    let frame = read_grpc_body(body).await?;
    let payload = unwrap_grpc(&frame)?;
    let outcome = dispatch(method, payload, stats);
    send_response(respond, outcome).map_err(|e| e.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn varint_roundtrip() {
        for v in [0u64, 1, 127, 128, 300, u32::MAX as u64, u64::MAX] {
            let mut buf = Vec::new();
            write_varint(&mut buf, v);
            let (decoded, used) = read_varint(&buf).unwrap();
            assert_eq!(decoded, v);
            assert_eq!(used, buf.len());
        }
    }

    #[test]
    fn stat_encode_decode_via_registry() {
        let registry = StatsRegistry::new();
        registry.add("inbound>>>socks>>>traffic>>>uplink", 300);
        let entries = registry.list(false);
        let wire = encode_stats_response(&entries);
        // Field 1 (Stat) length-delimited, then Stat{Name=1,Value=2}.
        assert_eq!(wire[0], field_key(1, 2) as u8);
        // Round-trip the embedded Stat by reading its name and value.
        let (stat_len, used) = read_varint(&wire[1..]).unwrap();
        let stat = &wire[1 + used..1 + used + stat_len as usize];
        let (key, used) = read_varint(stat).unwrap();
        assert_eq!(key, field_key(1, 2));
        let (name_len, used2) = read_varint(&stat[used..]).unwrap();
        let name = &stat[used + used2..used + used2 + name_len as usize];
        assert_eq!(name, b"inbound>>>socks>>>traffic>>>uplink");
    }

    #[test]
    fn decode_name_and_reset() {
        let mut req = Vec::new();
        write_varint(&mut req, field_key(1, 2));
        write_varint(&mut req, b"^inbound".len() as u64);
        req.extend_from_slice(b"^inbound");
        write_varint(&mut req, field_key(2, 0));
        write_varint(&mut req, 1);
        let (name, reset) = decode_name_reset(&req).unwrap();
        assert_eq!(name, "^inbound");
        assert!(reset);
    }

    #[test]
    fn grpc_frame_wrap_unwrap() {
        let framed = grpc_frame(b"hello");
        assert_eq!(framed[0], 0);
        assert_eq!(&framed[1..5], &[0, 0, 0, 5]);
        assert_eq!(unwrap_grpc(&framed).unwrap(), b"hello");
        assert!(unwrap_grpc(b"\x01\x00\x00\x00\x00").is_err());
    }
}
