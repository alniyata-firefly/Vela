use std::{net::SocketAddr, sync::Arc, time::Duration};

use dashmap::DashMap;
use once_cell::sync::Lazy;
use vela_core::{
    socket::tcp::VirtualTcpSocket,
    tunnel::{
        Tunnel, TunnelError,
        framed::{FramedReader, FramedWriter, TCP_GSO_MAX_PACKET_BYTES},
        wrapper::TunnelWrapper,
    },
};
use vela_reality::{
    RealityClientConfig, RealityKeypair, RealityServerAccept, RealityServerConfig,
    RealityServerState, accept_reality, connect_reality, run_fallback_proxy,
};

pub fn generate_keypair() -> RealityKeypair {
    RealityKeypair::generate()
}

use crate::proto::common::TunnelInfo;

pub(crate) const CONNECT_TIMEOUT: Duration = Duration::from_secs(20);
pub(crate) const SERVER_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);

static SERVER_STATES: Lazy<DashMap<String, Arc<RealityServerState>>> = Lazy::new(DashMap::new);

fn get_or_create_server_state(
    local_url: &url::Url,
) -> Result<Arc<RealityServerState>, TunnelError> {
    let key = local_url.as_str().to_owned();
    if let Some(existing) = SERVER_STATES.get(&key) {
        return Ok(existing.clone());
    }
    let cfg = RealityServerConfig::from_url(local_url)
        .map_err(|e| TunnelError::ProtocolError(format!("invalid reality server url: {e}")))?;
    let state = RealityServerState::new(cfg);
    SERVER_STATES.insert(key, state.clone());
    Ok(state)
}

fn socket_url(addr: SocketAddr) -> url::Url {
    let mut url = url::Url::parse("reality://0.0.0.0").unwrap();
    url.set_ip_host(addr.ip()).unwrap();
    url.set_port(Some(addr.port())).unwrap();
    url
}

fn build_reality_tunnel<S>(
    mut stream: vela_reality::RealityStream<S>,
    local_addr: url::Url,
    remote_addr: url::Url,
    resolved_remote_addr: Option<url::Url>,
    #[cfg(target_os = "linux")] ktls_fd: Option<std::os::fd::RawFd>,
) -> Box<dyn Tunnel>
where
    S: VirtualTcpSocket,
{
    #[cfg(target_os = "linux")]
    if let Some(fd) = ktls_fd {
        let act = stream.try_enable_ktls(fd);
        tracing::info!(
            ktls_tx = act.tx,
            ktls_rx = act.rx,
            local = %local_addr,
            "REALITY Linux kTLS offload negotiated"
        );
        match stream.into_inner_if_full_ktls() {
            Ok(raw_socket) => {
                let (r, w) = raw_socket.into_split();
                return Box::new(TunnelWrapper::new(
                    FramedReader::new(r, TCP_GSO_MAX_PACKET_BYTES),
                    FramedWriter::new(w),
                    Some(TunnelInfo {
                        tunnel_type: "reality".to_owned(),
                        local_addr: Some(local_addr.into()),
                        remote_addr: Some(remote_addr.into()),
                        resolved_remote_addr: resolved_remote_addr.map(Into::into),
                    }),
                ));
            }
            Err(s) => stream = s,
        }
    }

    let (r, w) = tokio::io::split(stream);
    Box::new(TunnelWrapper::new(
        FramedReader::new(r, TCP_GSO_MAX_PACKET_BYTES),
        FramedWriter::new(w),
        Some(TunnelInfo {
            tunnel_type: "reality".to_owned(),
            local_addr: Some(local_addr.into()),
            remote_addr: Some(remote_addr.into()),
            resolved_remote_addr: resolved_remote_addr.map(Into::into),
        }),
    ))
}

pub(crate) async fn upgrade_connected<S>(
    stream: S,
    requested_url: url::Url,
    #[cfg(target_os = "linux")] ktls_fd: Option<std::os::fd::RawFd>,
) -> Result<Box<dyn Tunnel>, TunnelError>
where
    S: VirtualTcpSocket,
{
    let cfg = RealityClientConfig::from_url(&requested_url)
        .map_err(|e| TunnelError::ProtocolError(format!("invalid reality client url: {e}")))?;
    let local_addr = socket_url(stream.local_addr()?);
    let resolved_remote_addr = stream.peer_addr().ok().map(socket_url);
    let tls_stream = connect_reality(stream, &cfg)
        .await
        .map_err(|e| TunnelError::ProtocolError(format!("reality client handshake failed: {e}")))?;
    Ok(build_reality_tunnel(
        tls_stream,
        local_addr,
        requested_url,
        resolved_remote_addr,
        #[cfg(target_os = "linux")]
        if cfg.ktls { ktls_fd } else { None },
    ))
}

pub(crate) async fn upgrade_accepted<S>(
    stream: S,
    local_url: url::Url,
    #[cfg(target_os = "linux")] ktls_fd: Option<std::os::fd::RawFd>,
) -> Result<Box<dyn Tunnel>, TunnelError>
where
    S: VirtualTcpSocket,
{
    let state = get_or_create_server_state(&local_url)?;
    let local_addr = stream
        .local_addr()
        .map(socket_url)
        .unwrap_or_else(|_| vela_core::connectivity::manual::redacted_endpoint_url(&local_url));
    let remote_addr = socket_url(stream.peer_addr()?);

    match accept_reality(stream, &state).await {
        Ok(RealityServerAccept::Authenticated(tls_stream)) => Ok(build_reality_tunnel(
            tls_stream,
            local_addr,
            remote_addr.clone(),
            Some(remote_addr),
            #[cfg(target_os = "linux")]
            if state.config.ktls { ktls_fd } else { None },
        )),
        Ok(RealityServerAccept::Fallback {
            stream,
            buffered,
            reason,
        }) => {
            tracing::debug!(
                %remote_addr,
                dest = %state.config.dest,
                reason = %reason,
                "REALITY unauthorized/probe connection routed to transparent fallback"
            );
            let dest = state.config.dest.clone();
            let sem = state.fallback_sem.clone();
            tokio::spawn(async move {
                run_fallback_proxy(stream, buffered, dest, sem).await;
            });
            Err(TunnelError::ProtocolError(format!(
                "reality fallback ({reason})"
            )))
        }
        Err(err) => Err(TunnelError::ProtocolError(format!(
            "reality server handshake error: {err}"
        ))),
    }
}
