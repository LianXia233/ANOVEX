//! DNS over HTTPS server (RFC 8484): GET `?dns=` and POST `application/dns-message`.

use std::net::SocketAddr;
use std::sync::Arc;

use axum::body::Bytes;
use axum::extract::{ConnectInfo, Query, State};
use axum::http::{header, HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use axum::Router;
use base64::Engine;
use serde::Deserialize;
use tokio_util::sync::CancellationToken;

use crate::engine::DnsEngine;
use crate::message::Message;
use crate::router::DnsQueryMeta;

#[derive(Clone)]
pub struct DohState {
    pub engine: Arc<DnsEngine>,
    pub inbound_tag: String,
}

#[derive(Deserialize)]
struct DohGet {
    dns: String,
}

async fn answer(state: &DohState, body: &[u8], client: Option<SocketAddr>) -> Response {
    let query = match Message::parse(body) {
        Ok(query) => query,
        Err(e) => {
            return (StatusCode::BAD_REQUEST, format!("bad dns message: {e}")).into_response()
        }
    };
    let meta = DnsQueryMeta {
        domain: None,
        inbound: Some(state.inbound_tag.as_str()),
        network: Some("https"),
        query_type: query.question().map(|q| q.qtype.code()),
        source_ip: client.map(|a| a.ip()),
        source_port: client.map(|a| a.port()),
    };
    let response = state.engine.handle(&query, &meta).await;
    let bytes = response.to_bytes();
    let mut res = (StatusCode::OK, bytes).into_response();
    res.headers_mut().insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("application/dns-message"),
    );
    res
}

async fn get_query(
    State(state): State<Arc<DohState>>,
    ConnectInfo(client): ConnectInfo<SocketAddr>,
    Query(params): Query<DohGet>,
) -> Response {
    let decoded = match base64::engine::general_purpose::URL_SAFE_NO_PAD.decode(params.dns) {
        Ok(bytes) => bytes,
        Err(_) => return (StatusCode::BAD_REQUEST, "invalid base64url").into_response(),
    };
    answer(&state, &decoded, Some(client)).await
}

async fn post_query(
    State(state): State<Arc<DohState>>,
    ConnectInfo(client): ConnectInfo<SocketAddr>,
    body: Bytes,
) -> Response {
    if body.len() > 65535 {
        return (StatusCode::PAYLOAD_TOO_LARGE, "dns message too large").into_response();
    }
    answer(&state, &body, Some(client)).await
}

pub fn router(state: Arc<DohState>, path: &str) -> Router {
    Router::new()
        .route(path, get(get_query).post(post_query))
        .with_state(state)
}

pub async fn serve(
    listener: tokio::net::TcpListener,
    engine: Arc<DnsEngine>,
    inbound_tag: String,
    path: String,
    shutdown: CancellationToken,
) -> std::io::Result<()> {
    let addr = listener.local_addr()?;
    tracing::info!(%addr, %path, "dns over https listening");
    let state = Arc::new(DohState {
        engine,
        inbound_tag,
    });
    axum::serve(
        listener,
        router(state, &path).into_make_service_with_connect_info::<SocketAddr>(),
    )
    .with_graceful_shutdown(async move { shutdown.cancelled().await })
    .await
}
