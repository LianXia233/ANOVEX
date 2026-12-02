//! V2Ray gRPC transport framing ( gunservice / `transport.v2raygrpc.Hunk` ).
//!
//! Over HTTP/2 the client opens a bidirectional stream `POST /{service}/Tun` with
//! `content-type: application/grpc`. Each direction carries a sequence of gRPC messages:
//!
//! ```text
//! [compression:u8 = 0][length:u32 BE][protobuf Hunk message]
//! Hunk message = [field tag:0x0a][varint data_len][data bytes]
//! ```
//!
//! This module only implements the message framing and a streaming decoder that tolerates gRPC
//! messages split across HTTP/2 DATA frames. The HTTP/2 plumbing lives in the protocol layer.

use std::io;

use bytes::Bytes;
use h2::client;
use http::{header, Method, Request, StatusCode, Uri};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

use anovex_route::outbound::OutboundStream;

/// V2Ray gRPC transport configuration.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct GrpcConfig {
    pub service_name: String,
}

/// Encodes one payload as a complete gRPC message (5-byte header + protobuf `Hunk`).
pub fn encode_message(data: &[u8]) -> Vec<u8> {
    let mut inner = Vec::with_capacity(data.len() + 10);
    inner.push(0x0a); // field 1 (`data`), wire type 2 (length-delimited)
    encode_varint(data.len() as u64, &mut inner);
    inner.extend_from_slice(data);

    let mut frame = Vec::with_capacity(inner.len() + 5);
    frame.push(0); // compression flag: uncompressed
    frame.extend_from_slice(&(inner.len() as u32).to_be_bytes());
    frame.extend_from_slice(&inner);
    frame
}

fn encode_varint(mut value: u64, out: &mut Vec<u8>) {
    while value >= 0x80 {
        out.push((value as u8) | 0x80);
        value >>= 7;
    }
    out.push(value as u8);
}

fn decode_varint(buf: &[u8], pos: &mut usize) -> io::Result<u64> {
    let mut value = 0u64;
    let mut shift = 0;
    while *pos < buf.len() {
        let byte = buf[*pos];
        *pos += 1;
        value |= ((byte & 0x7f) as u64) << shift;
        if byte & 0x80 == 0 {
            return Ok(value);
        }
        shift += 7;
        if shift >= 64 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "grpc varint too long",
            ));
        }
    }
    Err(io::Error::new(
        io::ErrorKind::UnexpectedEof,
        "grpc varint truncated",
    ))
}

/// Decodes one complete gRPC message, returning its `Hunk.data` payload. `frame` must contain
/// exactly one message (header + protobuf body); the streaming decoder below handles splits.
pub fn decode_message(frame: &[u8]) -> io::Result<&[u8]> {
    if frame.len() < 5 {
        return Err(io::Error::new(
            io::ErrorKind::UnexpectedEof,
            "grpc message header truncated",
        ));
    }
    if frame[0] != 0 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "grpc compressed messages are not supported",
        ));
    }
    let len = u32::from_be_bytes([frame[1], frame[2], frame[3], frame[4]]) as usize;
    let body = frame.get(5..5 + len).ok_or_else(|| {
        io::Error::new(io::ErrorKind::UnexpectedEof, "grpc message body truncated")
    })?;
    let mut pos = 0;
    let tag = decode_varint(body, &mut pos)?;
    if tag != 0x0a {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("grpc unexpected Hunk field tag {tag}"),
        ));
    }
    let data_len = decode_varint(body, &mut pos)? as usize;
    let data = body
        .get(pos..pos + data_len)
        .ok_or_else(|| io::Error::new(io::ErrorKind::UnexpectedEof, "grpc Hunk data truncated"))?;
    Ok(data)
}

/// Incremental decoder: accumulates arbitrary byte chunks and yields complete payloads. This is
/// required because HTTP/2 DATA frames do not align with gRPC message boundaries.
#[derive(Default)]
pub struct MessageDecoder {
    buf: Vec<u8>,
}

impl MessageDecoder {
    pub fn new() -> Self {
        Self::default()
    }

    /// Feeds a chunk and drains every complete message payload into `out`.
    pub fn push(&mut self, chunk: &[u8], out: &mut Vec<Vec<u8>>) -> io::Result<()> {
        self.buf.extend_from_slice(chunk);
        loop {
            if self.buf.len() < 5 {
                return Ok(());
            }
            if self.buf[0] != 0 {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "grpc compressed messages are not supported",
                ));
            }
            let len =
                u32::from_be_bytes([self.buf[1], self.buf[2], self.buf[3], self.buf[4]]) as usize;
            if len > 64 * 1024 * 1024 {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "grpc message too large",
                ));
            }
            let total = 5 + len;
            if self.buf.len() < total {
                return Ok(());
            }
            let data = decode_message(&self.buf[..total])?.to_vec();
            out.push(data);
            self.buf.drain(..total);
        }
    }

    pub fn pending(&self) -> usize {
        self.buf.len()
    }
}

/// Sends one gRPC message over an h2 stream, waiting for flow-control capacity. Mirrors the
/// flow-control handling used by the Naive (HTTP/2 CONNECT) transport.
async fn send_message(
    send: &mut h2::SendStream<Bytes>,
    data: Bytes,
    end: bool,
) -> Result<(), h2::Error> {
    let want = data.len();
    if !end && want > 0 {
        send.reserve_capacity(want);
        while send.capacity() < want {
            match std::future::poll_fn(|cx| send.poll_capacity(cx)).await {
                Some(Ok(_)) => {}
                Some(Err(e)) => return Err(e),
                None => break,
            }
        }
    }
    send.send_data(data, end)
}

/// Opens a client gRPC `Tun` stream over an already established HTTP/2-capable transport
/// (TLS with ALPN `h2` or plain TCP). Returns a byte stream for the proxy header + payload.
pub async fn client_request<S>(io: S, service: &str) -> Result<Box<dyn OutboundStream>, String>
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static,
{
    let (mut sender, connection) = client::handshake(io)
        .await
        .map_err(|e| format!("grpc h2 handshake: {e}"))?;
    tokio::spawn(async move {
        let _ = connection.await;
    });

    let path = format!("/{}/Tun", service.trim_matches('/'));
    let uri: Uri = path
        .parse()
        .map_err(|e| format!("grpc bad service path `{path}`: {e}"))?;
    let request = Request::builder()
        .method(Method::POST)
        .uri(uri)
        .header(header::CONTENT_TYPE, "application/grpc")
        .header("te", "trailers")
        .body(())
        .map_err(|e| format!("grpc request: {e}"))?;
    let (response, send) = sender
        .send_request(request, false)
        .map_err(|e| format!("grpc send request: {e}"))?;
    let response = response.await.map_err(|e| format!("grpc response: {e}"))?;
    if response.status() != StatusCode::OK {
        return Err(format!("grpc server rejected Tun: {}", response.status()));
    }
    Ok(Box::new(bridge_stream(
        send,
        response.into_body(),
        64 * 1024,
    )))
}

/// Accepts one server-side gRPC `Tun` request and returns a byte stream for the proxy data plane.
/// Validates the method, path and content-type, then answers 200 and bridges the bidirectional
/// stream.
pub fn server_request(
    request: Request<h2::RecvStream>,
    mut respond: h2::server::SendResponse<Bytes>,
    service: &str,
) -> Result<Box<dyn OutboundStream>, String> {
    if request.method() != Method::POST {
        return Err(format!("grpc expects POST, got {}", request.method()));
    }
    let expected = format!("/{}/Tun", service.trim_matches('/'));
    if request.uri().path() != expected {
        return Err(format!(
            "grpc path mismatch: {} != {expected}",
            request.uri().path()
        ));
    }
    let content_type = request
        .headers()
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    if !content_type.eq_ignore_ascii_case("application/grpc") {
        return Err(format!("grpc unexpected content-type: {content_type}"));
    }
    let response = http::Response::builder()
        .status(StatusCode::OK)
        .header(header::CONTENT_TYPE, "application/grpc")
        .body(())
        .map_err(|e| format!("grpc response: {e}"))?;
    let send = respond
        .send_response(response, false)
        .map_err(|e| format!("grpc send response: {e}"))?;
    Ok(Box::new(bridge_stream(
        send,
        request.into_body(),
        64 * 1024,
    )))
}

/// Bridges an HTTP/2 bidirectional gRPC stream into a byte stream suitable for the proxy
/// data plane. Returns the local half of an in-memory duplex; two background tasks translate
/// between raw bytes and gRPC `Hunk` messages in both directions.
pub fn bridge_stream(
    mut send: h2::SendStream<Bytes>,
    mut recv: h2::RecvStream,
    buffer: usize,
) -> impl tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static {
    let (local, remote) = tokio::io::duplex(buffer);
    let (local_read, local_write) = tokio::io::split(local);
    let (mut remote_read, mut remote_write) = tokio::io::split(remote);

    // local writes -> gRPC messages -> h2 send stream
    tokio::spawn(async move {
        let mut buf = vec![0u8; 16 * 1024];
        loop {
            match remote_read.read(&mut buf).await {
                Ok(0) | Err(_) => {
                    let _ = send_message(&mut send, Bytes::new(), true).await;
                    break;
                }
                Ok(n) => {
                    let frame = encode_message(&buf[..n]);
                    if send_message(&mut send, Bytes::from(frame), false)
                        .await
                        .is_err()
                    {
                        break;
                    }
                }
            }
        }
    });

    // h2 recv stream -> gRPC messages -> local reads
    tokio::spawn(async move {
        let mut decoder = MessageDecoder::new();
        let mut payloads = Vec::new();
        while let Some(chunk) = recv.data().await {
            let Ok(chunk) = chunk else { break };
            let len = chunk.len();
            if decoder.push(&chunk, &mut payloads).is_err() {
                break;
            }
            let _ = recv.flow_control().release_capacity(len);
            for payload in payloads.drain(..) {
                if remote_write.write_all(&payload).await.is_err() {
                    return;
                }
            }
        }
        let _ = remote_write.shutdown().await;
    });

    // Keep the split halves' type alive; the caller reads/writes through the joined stream.
    tokio::io::join(local_read, local_write)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn message_round_trip() {
        let payload = b"hello grpc";
        let frame = encode_message(payload);
        assert_eq!(frame[0], 0);
        assert_eq!(decode_message(&frame).unwrap(), payload);
    }

    #[test]
    fn message_round_trip_large_varint() {
        let payload = vec![7u8; 300];
        let frame = encode_message(&payload);
        assert_eq!(decode_message(&frame).unwrap(), payload.as_slice());
    }

    #[test]
    fn decoder_handles_split_frames() {
        let a = encode_message(b"first");
        let b = encode_message(&[9u8; 200]);
        let mut stream = Vec::new();
        stream.extend_from_slice(&a);
        stream.extend_from_slice(&b);

        let mut decoder = MessageDecoder::new();
        let mut out = Vec::new();
        // Feed one byte at a time to force message-boundary misalignment.
        for byte in stream {
            decoder.push(&[byte], &mut out).unwrap();
        }
        assert_eq!(out.len(), 2);
        assert_eq!(out[0], b"first");
        assert_eq!(out[1], vec![9u8; 200]);
        assert_eq!(decoder.pending(), 0);
    }
}
