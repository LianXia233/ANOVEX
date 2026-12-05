//! VMess inbound (AEAD authentication, standard chunked data), plain or TLS.

use std::collections::HashSet;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio_rustls::TlsAcceptor;
use tokio_util::sync::CancellationToken;

use super::socks::listen_addr;
use super::{open_tcp, Inbound, InboundContext, InboundError};
use anovex_common::addr::SocksAddr;
use anovex_route::outbound::OutboundUdp;

use crate::vmess::{encode_response_header, parse_header_len, parse_request, CMD_TCP, CMD_UDP};

pub struct VmessInbound {
    tag: String,
    listen: String,
    port: u16,
    users: HashSet<[u8; 16]>,
    acceptor: Option<TlsAcceptor>,
    handshake_timeout: Duration,
}

impl VmessInbound {
    pub fn new(
        tag: impl Into<String>,
        listen: impl Into<String>,
        port: u16,
        users: impl IntoIterator<Item = [u8; 16]>,
        acceptor: Option<TlsAcceptor>,
        handshake_timeout: Duration,
    ) -> Self {
        Self {
            tag: tag.into(),
            listen: listen.into(),
            port,
            users: users.into_iter().collect(),
            acceptor,
            handshake_timeout,
        }
    }
}

#[async_trait]
impl Inbound for VmessInbound {
    fn tag(&self) -> &str {
        &self.tag
    }

    fn kind(&self) -> &'static str {
        "vmess"
    }

    async fn start(
        self: Arc<Self>,
        ctx: Arc<InboundContext>,
        shutdown: CancellationToken,
    ) -> Result<(), InboundError> {
        let addr: SocketAddr = listen_addr(&self.listen, self.port)?;
        let listener = TcpListener::bind(addr)
            .await
            .map_err(|source| InboundError::Bind {
                addr: addr.to_string(),
                source,
            })?;
        tracing::info!(tag = %self.tag, %addr, "vmess inbound listening");
        tokio::spawn(async move {
            loop {
                tokio::select! {
                    _ = shutdown.cancelled() => break,
                    accepted = listener.accept() => {
                        let Ok((stream, peer)) = accepted else { continue };
                        let ctx = ctx.clone();
                        let me = self.clone();
                        tokio::spawn(async move {
                            if let Err(e) = me.handle(stream, peer, ctx).await {
                                tracing::debug!(error = %e, %peer, "vmess connection ended");
                            }
                        });
                    }
                }
            }
        });
        Ok(())
    }
}

impl VmessInbound {
    async fn handle(
        &self,
        stream: TcpStream,
        peer: SocketAddr,
        ctx: Arc<InboundContext>,
    ) -> Result<(), InboundError> {
        let stream: Box<dyn anovex_route::outbound::OutboundStream> = match &self.acceptor {
            Some(acceptor) => Box::new(
                tokio::time::timeout(self.handshake_timeout, acceptor.accept(stream))
                    .await
                    .map_err(|_| InboundError::Protocol("vmess TLS handshake timed out".into()))?
                    .map_err(|e| InboundError::Protocol(format!("vmess TLS: {e}")))?,
            ),
            None => Box::new(stream),
        };
        let mut stream = stream;

        let mut prefix = vec![0u8; 42];
        tokio::time::timeout(self.handshake_timeout, stream.read_exact(&mut prefix))
            .await
            .map_err(|_| InboundError::Protocol("vmess header timed out".into()))??;

        let mut matched: Option<([u8; 16], u16)> = None;
        for uuid in &self.users {
            if let Ok(Some(len)) = parse_header_len(&prefix, uuid) {
                matched = Some((*uuid, len));
                break;
            }
        }
        let (uuid, header_len) =
            matched.ok_or_else(|| InboundError::Protocol("vmess unknown user".into()))?;
        let total = 42 + header_len as usize + 16;
        if total > prefix.len() {
            let mut rest = vec![0u8; total - prefix.len()];
            stream.read_exact(&mut rest).await?;
            prefix.extend_from_slice(&rest);
        }

        let (header, consumed) = parse_request(&prefix, &uuid)
            .map_err(|e| InboundError::Protocol(format!("vmess header: {e}")))?
            .ok_or_else(|| InboundError::Protocol("vmess header incomplete".into()))?;
        if consumed != prefix.len() {
            return Err(InboundError::Protocol(
                "vmess header length mismatch".into(),
            ));
        }
        if header.command != CMD_TCP && header.command != CMD_UDP {
            return Err(InboundError::Unsupported(format!(
                "vmess command {} is not implemented",
                header.command
            )));
        }
        // Standard(0x01) + chunk masking(0x04) + global padding(0x08) are supported. Anything
        // else (connection reuse, auth length) changes semantics we do not implement.
        let masking = header.option & 0x04 != 0;
        let padding = header.option & 0x08 != 0;
        if header.option & 0x01 == 0 || header.option & !0x0d != 0 || (padding && !masking) {
            return Err(InboundError::Unsupported(format!(
                "vmess option 0x{:02x} is not implemented (supported: 0x01, 0x05, 0x09, 0x0d)",
                header.option
            )));
        }
        let cipher = crate::vmess::VmessCipher::from_wire(header.security).ok_or_else(|| {
            InboundError::Unsupported(format!(
                "vmess security {} is not implemented",
                header.security
            ))
        })?;

        // Send the response header before any payload (both TCP and UDP modes).
        let response = encode_response_header(header.response_v, &header.key, &header.iv);
        stream.write_all(&response).await?;
        stream.flush().await?;

        if header.command == CMD_UDP {
            return self
                .handle_udp(
                    stream,
                    ctx,
                    peer,
                    header.target,
                    header.key,
                    header.iv,
                    cipher,
                    masking,
                    padding,
                )
                .await;
        }

        let mut remote = open_tcp(&ctx, &header.target, peer, "tcp").await?;
        // `stream` is TLS or plain; re-split so both directions run the chunk codec.
        let (read_half, write_half) = tokio::io::split(stream);
        let key = resp_key(&header.key);
        let iv = resp_iv(&header.iv);
        let mut reader =
            crate::vmess::SplitChunkReader::with_cipher(read_half, header.key, header.iv, cipher);
        let mut writer = crate::vmess::SplitChunkWriter::with_cipher(write_half, key, iv, cipher);
        if masking {
            reader = reader.with_masking(&header.iv, padding);
            writer = writer.with_masking(&iv, padding);
        }
        let mut vmess = crate::vmess::VmessStreamGeneric::new(reader, writer);
        tokio::io::copy_bidirectional(&mut vmess, &mut remote).await?;
        Ok(())
    }

    /// VMess UDP binds one AEAD chunk stream to one destination. Each chunk read from the client
    /// is one datagram; replies from the UDP session are written back as chunks.
    #[allow(clippy::too_many_arguments)]
    async fn handle_udp(
        &self,
        stream: Box<dyn anovex_route::outbound::OutboundStream>,
        ctx: Arc<InboundContext>,
        peer: SocketAddr,
        target: SocksAddr,
        key: [u8; 16],
        iv: [u8; 16],
        cipher: crate::vmess::VmessCipher,
        masking: bool,
        padding: bool,
    ) -> Result<(), InboundError> {
        let session: Arc<Box<dyn OutboundUdp>> =
            match super::open_udp_session(&ctx, &target, peer).await {
                Ok(s) => Arc::new(s),
                Err(e) => {
                    tracing::debug!(error = %e, "vmess udp outbound has no UDP support");
                    return Ok(());
                }
            };

        // Wrap the AEAD chunk codec around the stream: client datagrams are read as chunks, and
        // UDP replies are written back as chunks. Note the reader decrypts with the request key
        // while the writer encrypts with the derived response key (same as TCP mode).
        let (read_half, write_half) = tokio::io::split(stream);
        let mut reader = crate::vmess::SplitChunkReader::with_cipher(read_half, key, iv, cipher);
        let response_iv = resp_iv(&iv);
        let mut writer = crate::vmess::SplitChunkWriter::with_cipher(
            write_half,
            resp_key(&key),
            response_iv,
            cipher,
        );
        if masking {
            reader = reader.with_masking(&iv, padding);
            writer = writer.with_masking(&response_iv, padding);
        }

        let reader_session = Arc::clone(&session);
        let reply_task = tokio::spawn(async move {
            let mut buf = vec![0u8; 64 * 1024];
            loop {
                match reader_session.recv_from(&mut buf).await {
                    Ok((n, _)) if n > 0 => {
                        if writer.write_all(&buf[..n]).await.is_err()
                            || writer.flush().await.is_err()
                        {
                            break;
                        }
                    }
                    _ => break,
                }
            }
        });

        let mut buf = vec![0u8; 64 * 1024];
        loop {
            match reader.read(&mut buf).await {
                Ok(0) | Err(_) => break,
                Ok(n) => {
                    if let Err(e) = session.send_to(&buf[..n], &target).await {
                        tracing::debug!(target = %target, error = %e, "vmess udp send failed");
                    }
                }
            }
        }
        reply_task.abort();
        Ok(())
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
