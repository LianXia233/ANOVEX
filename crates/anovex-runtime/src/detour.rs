//! In-process TCP bridge used to implement `outbound.detour`.
//!
//! The protocol dialers produce concrete `TcpStream`s, so an outbound cannot directly hand its
//! TLS/WS stack a stream opened by another outbound. For the detour-capable (TCP-carried)
//! protocols we instead bind a loopback listener, have it open the real server connection through
//! the detour outbound, and let the protocol dial `127.0.0.1:<port>`. The extra loopback hop is
//! local and keeps the detour semantics identical to sing-box's stream-typed dialer.

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use anovex_common::addr::SocksAddr;
use anovex_route::outbound::{Outbound, OutboundTarget};
use tokio::net::TcpListener;
use tokio_util::sync::CancellationToken;

/// Starts a loopback bridge whose accepted connections are connected to `target` through
/// `detour`. The returned address is what the outer protocol should use as its server.
pub(crate) async fn start(
    tag: String,
    detour: Arc<dyn Outbound>,
    target: SocksAddr,
    timeout: Duration,
    cancel: CancellationToken,
) -> std::io::Result<SocketAddr> {
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    let token = cancel.child_token();
    tokio::spawn(async move {
        loop {
            let accepted = tokio::select! {
                _ = token.cancelled() => break,
                accepted = listener.accept() => accepted,
            };
            let Ok((client, _)) = accepted else {
                break;
            };
            let detour = Arc::clone(&detour);
            let target = target.clone();
            let tag = tag.clone();
            tokio::spawn(async move {
                let outbound_target = match &target {
                    SocksAddr::Domain(domain, port) => OutboundTarget::domain(domain, *port),
                    SocksAddr::Ip(ip, port) => OutboundTarget::socket(SocketAddr::new(*ip, *port)),
                };
                let result = tokio::time::timeout(timeout, detour.connect(&outbound_target)).await;
                let mut remote = match result {
                    Ok(Ok(stream)) => stream,
                    Ok(Err(e)) => {
                        tracing::debug!(%tag, error = %e, "detour bridge connect failed");
                        return;
                    }
                    Err(_) => {
                        tracing::debug!(%tag, "detour bridge connect timed out");
                        return;
                    }
                };
                let mut client = client;
                let _ = tokio::io::copy_bidirectional(&mut client, &mut *remote).await;
            });
        }
        tracing::debug!(%tag, %addr, "detour bridge stopped");
    });
    Ok(addr)
}
