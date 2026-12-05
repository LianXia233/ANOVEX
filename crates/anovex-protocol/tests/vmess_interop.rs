//! Interop test: drive ANOVEX's VMess request encoding against a real sing-vmess server.
//!
//! The reference server listens on 127.0.0.1:18543 (VMess AEAD) and relays to an origin on
//! 127.0.0.1:18080 that writes `HELLO-FROM-ORIGIN\n` and then echoes. A successful run proves the
//! request header layout, chunk framing, and lazy response-header read all match the reference
//! implementation.

use std::io;
use std::pin::Pin;
use std::task::{Context, Poll};

use anovex_protocol::vmess::{
    encode_request, ChunkReader, ChunkWriter, RequestHeader, ResponseHeaderState, CMD_TCP,
    OPT_STANDARD, SEC_AES128_GCM,
};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::net::TcpStream;

fn uuid() -> [u8; 16] {
    // 943e3b87-94bc-4b23-8e18-caba5ce9c12a
    [
        0x94, 0x3e, 0x3b, 0x87, 0x94, 0xbc, 0x4b, 0x23, 0x8e, 0x18, 0xca, 0xba, 0x5c, 0xe9, 0xc1,
        0x2a,
    ]
}

/// Combined stream: response direction reads chunks, request direction writes chunks.
struct Combined {
    reader: ChunkReader,
    writer: ChunkWriter,
}

impl AsyncRead for Combined {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.reader).poll_read(cx, buf)
    }
}

impl AsyncWrite for Combined {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.writer).poll_write(cx, buf)
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.writer).poll_flush(cx)
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.writer).poll_shutdown(cx)
    }
}

fn resp_key(req_key: &[u8; 16]) -> [u8; 16] {
    use sha2::{Digest, Sha256};
    let mut out = [0u8; 16];
    out.copy_from_slice(&Sha256::digest(req_key)[..16]);
    out
}

fn resp_iv(req_iv: &[u8; 16]) -> [u8; 16] {
    use sha2::{Digest, Sha256};
    let mut out = [0u8; 16];
    out.copy_from_slice(&Sha256::digest(req_iv)[..16]);
    out
}

/// Returns the offset of the first occurrence of `needle` in `haystack`.
fn find_subslice(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() || haystack.len() < needle.len() {
        return None;
    }
    haystack
        .windows(needle.len())
        .position(|window| window == needle)
}

#[tokio::test]
async fn interop_with_sing_vmess_server() {
    // This is an interop test against an external sing-vmess reference service. CI and ordinary
    // developer machines do not run it, so skip (rather than fail the whole workspace gate) when
    // the reference server is not listening. Start the service manually to exercise the test.
    let stream = match TcpStream::connect("127.0.0.1:18543").await {
        Ok(stream) => stream,
        Err(err) => {
            eprintln!(
                "skipping interop_with_sing_vmess_server: 127.0.0.1:18543 is not listening ({err})"
            );
            return;
        }
    };

    let target = anovex_common::addr::SocksAddr::Domain("127.0.0.1".into(), 18580);
    let header = RequestHeader {
        iv: rand::random(),
        key: rand::random(),
        response_v: rand::random(),
        option: OPT_STANDARD,
        security: SEC_AES128_GCM,
        command: CMD_TCP,
        target,
    };
    let envelope = encode_request(&uuid(), &header).expect("encode");
    println!("request envelope length = {}", envelope.len());
    println!(
        "AUTHID={}",
        envelope[..16]
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect::<String>()
    );

    // The request envelope is sent *raw* on the socket; only application payload goes through the
    // chunk layer. Writing it through ChunkWriter would encrypt the auth ID and make every server
    // reject the handshake.
    let mut raw = stream;
    raw.write_all(&envelope).await.expect("write raw envelope");
    raw.flush().await.expect("flush raw envelope");

    let (read_half, write_half) = raw.into_split();
    let writer = ChunkWriter::with_cipher(
        write_half,
        header.key,
        header.iv,
        anovex_protocol::vmess::VmessCipher::Aes128Gcm,
    );
    let reader = ChunkReader::with_cipher(
        read_half,
        resp_key(&header.key),
        resp_iv(&header.iv),
        anovex_protocol::vmess::VmessCipher::Aes128Gcm,
    )
    .with_response_header(ResponseHeaderState::new(
        &header.key,
        &header.iv,
        header.response_v,
    ));

    let mut combined = Combined { reader, writer };
    combined.write_all(b"PING\n").await.expect("write payload");
    combined.flush().await.expect("flush payload");

    let mut buf = vec![0u8; 1024];
    let n = tokio::time::timeout(std::time::Duration::from_secs(8), combined.read(&mut buf))
        .await
        .expect("read must not hang — lazy response header must not deadlock")
        .expect("read");
    let got = String::from_utf8_lossy(&buf[..n]).to_string();
    println!("received: {got:?}");
    assert!(
        got.contains("HELLO-FROM-ORIGIN"),
        "expected origin banner through the VMess tunnel, got {got:?}"
    );

    // Multi-chunk round trip: the origin echoes, so pushing a large payload back through the
    // tunnel exercises chunk boundaries in both directions. This is the case that fails on a real
    // airport when the 2-byte length read does not loop across TCP segments.
    let payload: Vec<u8> = (0..200_000u32).map(|i| (i % 251) as u8).collect();
    combined.write_all(&payload).await.expect("write bulk");
    combined.flush().await.expect("flush bulk");

    // Read until the full payload echo has arrived. The banner and the `PING` echo may land in
    // either the first read or this loop depending on TCP segmentation, so align on content
    // instead of a fixed offset.
    let mut echoed = Vec::with_capacity(payload.len() + 64);
    let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(30);
    loop {
        let mut chunk = vec![0u8; 8192];
        let n = tokio::time::timeout_at(deadline, combined.read(&mut chunk))
            .await
            .expect("bulk read must not hang")
            .expect("bulk read");
        if n == 0 {
            break;
        }
        echoed.extend_from_slice(&chunk[..n]);
        if let Some(pos) = find_subslice(&echoed, &payload) {
            if echoed.len() >= pos + payload.len() {
                break;
            }
        }
    }
    let start = find_subslice(&echoed, &payload)
        .unwrap_or_else(|| panic!("payload echo not found in {} received bytes", echoed.len()));
    let echoed = &echoed[start..start + payload.len()];
    println!("bulk echoed {} / {} bytes", echoed.len(), payload.len());
    assert_eq!(
        echoed.len(),
        payload.len(),
        "multi-chunk echo length mismatch"
    );
    assert!(
        echoed == payload.as_slice(),
        "multi-chunk echo content mismatch (first diff at {:?})",
        echoed.iter().zip(payload.iter()).position(|(a, b)| a != b)
    );
}
