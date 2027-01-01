use std::{
    collections::HashMap,
    sync::{
        Mutex,
        atomic::{AtomicUsize, Ordering},
    },
};

use super::super::*;
use crate::{
    config::peers::PeerRuntimeSnapshot,
    connectivity::{NoLocalListeners, manual::ManualInterfaceAddrs, stun::StunInfoCollector},
    host::{
        packet::host_packet_channel,
        testkit::{TestDns, TestHost, TestTcpSocket, TestUdpSocket},
    },
    peers::peer_manager::PortablePeerManagerConfig,
    socket::tcp::{TcpConnectOptions, VirtualTcpSocketFactory},
    tunnel::ring::create_ring_tunnel_pair,
};

const INTERFACE_IP: Ipv4Addr = Ipv4Addr::new(192, 168, 20, 2);
const PUBLIC_IP: Ipv4Addr = Ipv4Addr::new(198, 51, 100, 2);
const FALLBACK_IP: Ipv4Addr = Ipv4Addr::new(203, 0, 113, 2);

#[derive(Clone, Copy)]
enum DialResult {
    Success,
    Failure,
    Pending,
}

struct DialHost {
    results: HashMap<IpAddr, DialResult>,
    attempts: tokio::sync::mpsc::UnboundedSender<(SocketAddr, tokio::time::Instant)>,
    active: Arc<AtomicUsize>,
}

struct ActiveDial(Arc<AtomicUsize>);

impl Drop for ActiveDial {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::Relaxed);
    }
}

#[async_trait]
impl VirtualTcpSocketFactory for DialHost {
    type Socket = TestTcpSocket;

    async fn connect_tcp(&self, options: TcpConnectOptions) -> anyhow::Result<Self::Socket> {
        self.active.fetch_add(1, Ordering::Relaxed);
        let _active = ActiveDial(self.active.clone());
        self.attempts
            .send((options.remote_addr, tokio::time::Instant::now()))
            .unwrap();
        match self.results[&options.remote_addr.ip()] {
            DialResult::Success => Ok(TestTcpSocket(tokio::io::duplex(1024).0)),
            DialResult::Failure => anyhow::bail!("unreachable test address"),
            DialResult::Pending => std::future::pending().await,
        }
    }
}

#[async_trait]
impl VirtualUdpSocketFactory for DialHost {
    type Socket = TestUdpSocket;

    async fn bind_udp(&self, options: UdpBindOptions) -> anyhow::Result<Arc<Self::Socket>> {
        TestHost::default().bind_udp(options).await
    }
}

#[async_trait]
impl ManualConnectorHost for DialHost {
    async fn local_addr_for_remote(
        &self,
        _remote_addr: SocketAddr,
        _context: SocketContext,
    ) -> anyhow::Result<SocketAddr> {
        Ok("192.168.10.1:0".parse().unwrap())
    }

    async fn interface_addrs(&self) -> anyhow::Result<ManualInterfaceAddrs> {
        Ok(ManualInterfaceAddrs {
            interface_ipv4s: Vec::new(),
            interface_ipv6s: Vec::new(),
            public_ipv6: None,
        })
    }
}

#[async_trait]
impl DirectConnectorHost for DialHost {
    async fn collect_ip_addrs(&self, _context: &SocketContext) -> GetIpListResponse {
        GetIpListResponse::default()
    }

    fn mapped_listeners(&self) -> Vec<Url> {
        Vec::new()
    }

    fn is_local_ip(&self, _ip: &IpAddr) -> bool {
        false
    }

    async fn preferred_ipv6_source(
        &self,
        _ip: Ipv6Addr,
        _context: SocketContext,
    ) -> Option<PreferredIpv6Source> {
        None
    }
}

struct PeerProtocol {
    remote: Arc<PeerManagerCore>,
    tasks: Mutex<JoinSet<()>>,
}

#[async_trait]
impl ClientProtocolUpgrader<TestTcpSocket> for PeerProtocol {
    fn supports_scheme(&self, scheme: &str) -> bool {
        matches!(scheme, "tcp" | "ws")
    }

    async fn upgrade_client(
        &self,
        _connected: ConnectedTransport<TestTcpSocket>,
        _requested_url: Url,
    ) -> anyhow::Result<Box<dyn Tunnel>> {
        let (client, server) = create_ring_tunnel_pair();
        let remote = self.remote.clone();
        self.tasks.lock().unwrap().spawn(async move {
            remote.add_tunnel_as_server(server).await.unwrap();
        });
        Ok(client)
    }
}

fn peer_manager() -> Arc<PeerManagerCore> {
    let mut runtime = PeerRuntimeSnapshot::default().runtime;
    runtime.core.peer_policy.encryption_required = false;
    let (sender, _receiver) = host_packet_channel();
    Arc::new(
        PeerManagerCore::new_portable_for_test(PortablePeerManagerConfig::new(runtime), sender)
            .unwrap(),
    )
}

type Attempts = tokio::sync::mpsc::UnboundedReceiver<(SocketAddr, tokio::time::Instant)>;

fn connector(
    interface_result: DialResult,
    public_result: DialResult,
) -> (
    Arc<DirectConnectorData<DialHost>>,
    Arc<PeerProtocol>,
    Attempts,
) {
    let (attempts, receiver) = tokio::sync::mpsc::unbounded_channel();
    let host = Arc::new(DialHost {
        results: [
            (INTERFACE_IP.into(), interface_result),
            (PUBLIC_IP.into(), public_result),
            (FALLBACK_IP.into(), DialResult::Success),
        ]
        .into_iter()
        .collect(),
        attempts,
        active: Arc::new(AtomicUsize::new(0)),
    });
    let dns = Arc::new(TestDns);
    let stun = Arc::new(StunInfoCollector::new(
        host.clone(),
        dns.clone(),
        SocketContext::default(),
        Vec::new(),
        Vec::new(),
        Vec::new(),
    ));
    let protocol = Arc::new(PeerProtocol {
        remote: peer_manager(),
        tasks: Mutex::new(JoinSet::new()),
    });
    let data = Arc::new(DirectConnectorData {
        peer_manager: peer_manager(),
        host,
        protected_tcp_ports: Arc::new(ProtectedTcpPortRegistry::default()),
        stun,
        running_listeners: Arc::new(NoLocalListeners),
        dns,
        protocol: protocol.clone(),
        options: DirectConnectorOptions::default(),
        listener_blacklist: ExpiringSet::default(),
        peer_blacklist: ExpiringSet::default(),
        ipv6_upgrades: Default::default(),
    });
    (data, protocol, receiver)
}

fn ip_list() -> GetIpListResponse {
    GetIpListResponse {
        interface_ipv4s: vec![INTERFACE_IP.into()],
        public_ipv4: Some(PUBLIC_IP.into()),
        listeners: vec![Url::parse("tcp://0.0.0.0:11010").unwrap().into()],
        ..Default::default()
    }
}

fn start(
    data: Arc<DirectConnectorData<DialHost>>,
    peer_id: PeerId,
) -> tokio::task::JoinHandle<anyhow::Result<()>> {
    tokio::spawn(async move {
        data.try_direct_connect_with_ip_list(peer_id, ip_list())
            .await
    })
}

async fn stop(data: &DirectConnectorData<DialHost>, protocol: &PeerProtocol) {
    data.peer_manager.clear_resources().await;
    protocol.remote.clear_resources().await;
}

#[tokio::test(start_paused = true)]
async fn interface_authentication_stops_deferred_dialing() {
    for expected in [INTERFACE_IP, PUBLIC_IP] {
        for wildcard_listener in [true, false] {
            let (data, protocol, mut attempts) =
                connector(DialResult::Success, DialResult::Success);
            let peer_id = protocol.remote.my_peer_id();
            let mut list = ip_list();
            list.interface_ipv4s = vec![expected.into()];
            list.public_ipv4 = Some(
                if expected == INTERFACE_IP {
                    PUBLIC_IP
                } else {
                    INTERFACE_IP
                }
                .into(),
            );
            if !wildcard_listener {
                list.listeners = [INTERFACE_IP, PUBLIC_IP]
                    .into_iter()
                    .map(|ip| Url::parse(&format!("tcp://{ip}:11010")).unwrap().into())
                    .collect();
            }
            data.try_direct_connect_with_ip_list(peer_id, list)
                .await
                .unwrap();

            assert!(data.peer_manager.has_directly_connected_conn(peer_id));
            assert_eq!(attempts.try_recv().unwrap().0.ip(), IpAddr::V4(expected));
            assert!(attempts.try_recv().is_err());
            stop(&data, &protocol).await;
        }
    }
}

#[tokio::test(start_paused = true)]
async fn cancelling_the_attempt_cancels_deferred_and_active_dials() {
    let (data, protocol, mut attempts) = connector(DialResult::Pending, DialResult::Pending);
    let task = start(data.clone(), protocol.remote.my_peer_id());
    assert_eq!(
        attempts.recv().await.unwrap().0.ip(),
        IpAddr::V4(INTERFACE_IP)
    );
    task.abort();
    assert!(task.await.unwrap_err().is_cancelled());
    tokio::time::advance(DIRECT_CONNECT_FALLBACK_DELAY).await;
    tokio::task::yield_now().await;
    assert!(attempts.try_recv().is_err());
    assert_eq!(data.host.active.load(Ordering::Relaxed), 0);
    stop(&data, &protocol).await;
}

#[tokio::test(start_paused = true)]
async fn slow_dns_does_not_hold_numeric_dials_or_their_fallback() {
    #[derive(Default)]
    struct PendingDns {
        queries: Mutex<Vec<String>>,
    }

    #[async_trait]
    impl DnsResolver for PendingDns {
        async fn resolve(&self, query: crate::host::dns::DnsQuery) -> anyhow::Result<Vec<IpAddr>> {
            self.queries.lock().unwrap().push(query.host);
            std::future::pending().await
        }
    }

    for advertise_interface in [true, false] {
        for wildcard_listener in [true, false] {
            let (mut data, protocol, mut attempts) =
                connector(DialResult::Pending, DialResult::Pending);
            let dns = Arc::new(PendingDns::default());
            Arc::get_mut(&mut data).unwrap().dns = dns.clone();
            let mut list = ip_list();
            if !wildcard_listener {
                list.listeners = [INTERFACE_IP, PUBLIC_IP]
                    .into_iter()
                    .map(|ip| Url::parse(&format!("tcp://{ip}:11010")).unwrap().into())
                    .collect();
            }
            if !advertise_interface {
                list.interface_ipv4s.clear();
                if wildcard_listener {
                    list.listeners.push(
                        Url::parse(&format!("tcp://{INTERFACE_IP}:11010"))
                            .unwrap()
                            .into(),
                    );
                }
            }
            list.listeners
                .push(Url::parse("tcp://pending.example:11010").unwrap().into());
            let peer_id = protocol.remote.my_peer_id();
            let started = tokio::time::Instant::now();
            let attempt_data = data.clone();
            let task = tokio::spawn(async move {
                attempt_data
                    .try_direct_connect_with_ip_list(peer_id, list)
                    .await
            });
            let (first, at) = tokio::time::timeout(Duration::from_millis(100), attempts.recv())
                .await
                .expect("literal listener must not wait for unrelated DNS")
                .unwrap();
            assert_eq!(at, started);
            let first = (first.ip(), at);
            let (second, at) = tokio::time::timeout(Duration::from_secs(1), attempts.recv())
                .await
                .expect("numeric fallback must not wait for DNS")
                .unwrap();
            let expected_delay = if advertise_interface {
                DIRECT_CONNECT_FALLBACK_DELAY
            } else {
                Duration::ZERO
            };
            let observed = [first, (second.ip(), at)];
            assert!(observed.contains(&(IpAddr::V4(INTERFACE_IP), started)));
            assert!(observed.contains(&(IpAddr::V4(PUBLIC_IP), started + expected_delay)));
            assert_eq!(dns.queries.lock().unwrap().as_slice(), ["pending.example"]);
            task.abort();
            assert!(task.await.unwrap_err().is_cancelled());
            stop(&data, &protocol).await;
        }
    }
}

#[tokio::test(start_paused = true)]
async fn failed_or_pending_interface_dial_does_not_hold_back_fallback() {
    for interface_result in [DialResult::Failure, DialResult::Pending] {
        let (data, protocol, mut attempts) = connector(interface_result, DialResult::Success);
        let started = tokio::time::Instant::now();
        let task = start(data.clone(), protocol.remote.my_peer_id());
        assert_eq!(
            attempts.recv().await.unwrap().0.ip(),
            IpAddr::V4(INTERFACE_IP)
        );
        let (fallback, at) = attempts.recv().await.unwrap();
        assert_eq!(fallback.ip(), IpAddr::V4(PUBLIC_IP));
        assert_eq!(at - started, DIRECT_CONNECT_FALLBACK_DELAY);
        task.await.unwrap().unwrap();
        assert!(
            data.peer_manager
                .has_directly_connected_conn(protocol.remote.my_peer_id())
        );
        stop(&data, &protocol).await;
    }
}

#[tokio::test(start_paused = true)]
async fn interface_candidates_start_concurrently_before_fallback() {
    let (data, protocol, mut attempts) = connector(DialResult::Pending, DialResult::Pending);
    let mut list = ip_list();
    list.interface_ipv4s.push(PUBLIC_IP.into());
    list.public_ipv4 = Some(FALLBACK_IP.into());
    let peer_id = protocol.remote.my_peer_id();
    let attempt_data = data.clone();
    let started = tokio::time::Instant::now();
    let task = tokio::spawn(async move {
        attempt_data
            .try_direct_connect_with_ip_list(peer_id, list)
            .await
    });
    let first = attempts.recv().await.unwrap();
    let second = attempts.recv().await.unwrap();
    assert_ne!(first.0.ip(), second.0.ip());
    assert_eq!(first.1, started);
    assert_eq!(second.1, started);
    let (fallback, at) = attempts.recv().await.unwrap();
    assert_eq!(fallback.ip(), IpAddr::V4(FALLBACK_IP));
    assert_eq!(at - started, DIRECT_CONNECT_FALLBACK_DELAY);
    task.await.unwrap().unwrap();
    stop(&data, &protocol).await;
}

#[tokio::test(start_paused = true)]
async fn no_interface_candidate_keeps_concurrent_dialing() {
    for advertise_interface in [true, false] {
        let (data, protocol, mut attempts) = connector(DialResult::Pending, DialResult::Pending);
        let mut list = ip_list();
        list.listeners = if advertise_interface {
            // An explicit listener must not expand to other interface addresses.
            [11010, 11011]
                .into_iter()
                .map(|port| {
                    Url::parse(&format!("tcp://{PUBLIC_IP}:{port}"))
                        .unwrap()
                        .into()
                })
                .collect()
        } else {
            list.interface_ipv4s.clear();
            [INTERFACE_IP, PUBLIC_IP]
                .into_iter()
                .map(|ip| Url::parse(&format!("tcp://{ip}:11010")).unwrap().into())
                .collect()
        };
        let started = tokio::time::Instant::now();
        let peer_id = protocol.remote.my_peer_id();
        let attempt_data = data.clone();
        let task = tokio::spawn(async move {
            attempt_data
                .try_direct_connect_with_ip_list(peer_id, list)
                .await
        });
        let first = attempts.recv().await.unwrap();
        let second = attempts.recv().await.unwrap();
        assert_ne!(first.0, second.0);
        if advertise_interface {
            assert_eq!(first.0.ip(), IpAddr::V4(PUBLIC_IP));
            assert_eq!(second.0.ip(), IpAddr::V4(PUBLIC_IP));
        }
        assert_eq!(first.1, started);
        assert_eq!(second.1, started);
        task.abort();
        assert!(task.await.unwrap_err().is_cancelled());
        tokio::task::yield_now().await;
        assert_eq!(data.host.active.load(Ordering::Relaxed), 0);
        stop(&data, &protocol).await;
    }
}

#[tokio::test(start_paused = true)]
async fn blacklisted_interface_candidate_does_not_delay_fallback() {
    let (data, protocol, mut attempts) = connector(DialResult::Pending, DialResult::Success);
    data.listener_blacklist.insert(
        ListenerBlacklistKey(
            protocol.remote.my_peer_id(),
            format!("tcp://{INTERFACE_IP}:11010"),
        ),
        DIRECT_CONNECTOR_BLACKLIST_TIMEOUT,
    );
    let started = tokio::time::Instant::now();
    start(data.clone(), protocol.remote.my_peer_id())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        attempts.try_recv().unwrap(),
        (SocketAddr::new(PUBLIC_IP.into(), 11010), started)
    );
    assert!(attempts.try_recv().is_err());
    stop(&data, &protocol).await;
}

#[tokio::test(start_paused = true)]
async fn existing_or_new_ordinary_connection_prevents_fallback() {
    for connect_before_attempt in [true, false] {
        let (data, protocol, mut attempts) = connector(DialResult::Pending, DialResult::Pending);
        let peer_id = protocol.remote.my_peer_id();
        let task = if connect_before_attempt {
            None
        } else {
            let task = start(data.clone(), peer_id);
            assert_eq!(
                attempts.recv().await.unwrap().0.ip(),
                IpAddr::V4(INTERFACE_IP)
            );
            Some(task)
        };
        let (client, server) = create_ring_tunnel_pair();
        let (client_result, server_result) = tokio::join!(
            data.peer_manager.add_client_tunnel(client),
            protocol.remote.add_tunnel_as_server(server),
        );
        client_result.unwrap();
        server_result.unwrap();
        assert!(data.peer_manager.has_directly_connected_conn(peer_id));
        if let Some(task) = task {
            tokio::time::advance(DIRECT_CONNECT_FALLBACK_DELAY).await;
            tokio::task::yield_now().await;
            assert!(attempts.try_recv().is_err());
            task.abort();
            assert!(task.await.unwrap_err().is_cancelled());
            tokio::task::yield_now().await;
            assert_eq!(data.host.active.load(Ordering::Relaxed), 0);
        } else {
            start(data.clone(), peer_id).await.unwrap().unwrap();
            assert!(attempts.try_recv().is_err());
        }
        stop(&data, &protocol).await;
    }
}

#[tokio::test(start_paused = true)]
async fn interface_priority_stays_within_the_default_protocol_group() {
    for default_protocol in ["tcp", "ws"] {
        let (mut data, protocol, mut attempts) =
            connector(DialResult::Success, DialResult::Success);
        Arc::get_mut(&mut data).unwrap().options.default_protocol = default_protocol.to_owned();
        let mut list = ip_list();
        list.listeners = [
            format!("tcp://{PUBLIC_IP}:11010"),
            "ws://0.0.0.0:11011".to_owned(),
        ]
        .into_iter()
        .map(|url| Url::parse(&url).unwrap().into())
        .collect();
        data.try_direct_connect_with_ip_list(protocol.remote.my_peer_id(), list)
            .await
            .unwrap();
        let expected = if default_protocol == "tcp" {
            PUBLIC_IP
        } else {
            INTERFACE_IP
        };
        assert_eq!(attempts.try_recv().unwrap().0.ip(), IpAddr::V4(expected));
        assert!(attempts.try_recv().is_err());
        stop(&data, &protocol).await;
    }
}

const GUA_IP: Ipv6Addr = Ipv6Addr::new(0x2408, 0x8207, 0, 0, 0, 0, 0, 2);
const LOCAL_ULA_SUBNET_A: Ipv6Addr = Ipv6Addr::new(0xfd00, 2, 2, 0, 0, 0, 0, 1);
const REMOTE_ULA_SUBNET_B: Ipv6Addr = Ipv6Addr::new(0xfd00, 3, 1, 0, 0, 0, 0, 1);
const ON_LINK_ULA_PEER_B: Ipv6Addr = Ipv6Addr::new(0xfd00, 3, 1, 0, 0, 0, 0, 2);

struct AddressedRingTunnel {
    inner: Box<dyn Tunnel>,
    info: crate::proto::common::TunnelInfo,
}

impl Tunnel for AddressedRingTunnel {
    fn split(&self) -> crate::tunnel::SplitTunnel {
        self.inner.split()
    }

    fn info(&self) -> Option<crate::proto::common::TunnelInfo> {
        Some(self.info.clone())
    }
}

struct Ipv6DialHost {
    results: Mutex<HashMap<IpAddr, DialResult>>,
    local_ip_list: GetIpListResponse,
    attempts: tokio::sync::mpsc::UnboundedSender<(SocketAddr, tokio::time::Instant)>,
}

#[async_trait]
impl VirtualTcpSocketFactory for Ipv6DialHost {
    type Socket = TestTcpSocket;

    async fn connect_tcp(&self, options: TcpConnectOptions) -> anyhow::Result<Self::Socket> {
        self.attempts
            .send((options.remote_addr, tokio::time::Instant::now()))
            .unwrap();
        let result = self
            .results
            .lock()
            .unwrap()
            .get(&options.remote_addr.ip())
            .copied()
            .unwrap_or(DialResult::Failure);
        match result {
            DialResult::Success => Ok(TestTcpSocket(tokio::io::duplex(1024).0)),
            DialResult::Failure => anyhow::bail!("unreachable test address"),
            DialResult::Pending => std::future::pending().await,
        }
    }
}

#[async_trait]
impl VirtualUdpSocketFactory for Ipv6DialHost {
    type Socket = TestUdpSocket;

    async fn bind_udp(&self, options: UdpBindOptions) -> anyhow::Result<Arc<Self::Socket>> {
        TestHost::default().bind_udp(options).await
    }
}

#[async_trait]
impl ManualConnectorHost for Ipv6DialHost {
    async fn local_addr_for_remote(
        &self,
        remote_addr: SocketAddr,
        _context: SocketContext,
    ) -> anyhow::Result<SocketAddr> {
        match remote_addr {
            SocketAddr::V4(_) => Ok("192.168.10.1:0".parse().unwrap()),
            SocketAddr::V6(_) => Ok(SocketAddr::new(IpAddr::V6(LOCAL_ULA_SUBNET_A), 0)),
        }
    }

    async fn interface_addrs(&self) -> anyhow::Result<ManualInterfaceAddrs> {
        Ok(ManualInterfaceAddrs {
            interface_ipv4s: Vec::new(),
            interface_ipv6s: self
                .local_ip_list
                .interface_ipv6s
                .iter()
                .copied()
                .map(Ipv6Addr::from)
                .collect(),
            public_ipv6: self.local_ip_list.public_ipv6.map(Ipv6Addr::from),
        })
    }
}

#[async_trait]
impl DirectConnectorHost for Ipv6DialHost {
    async fn collect_ip_addrs(&self, _context: &SocketContext) -> GetIpListResponse {
        self.local_ip_list.clone()
    }

    fn mapped_listeners(&self) -> Vec<Url> {
        Vec::new()
    }

    fn is_local_ip(&self, _ip: &IpAddr) -> bool {
        false
    }

    async fn preferred_ipv6_source(
        &self,
        _ip: Ipv6Addr,
        _context: SocketContext,
    ) -> Option<PreferredIpv6Source> {
        None
    }
}

struct Ipv6PeerProtocol {
    remote: Arc<PeerManagerCore>,
    tasks: Mutex<JoinSet<()>>,
}

#[async_trait]
impl ClientProtocolUpgrader<TestTcpSocket> for Ipv6PeerProtocol {
    fn supports_scheme(&self, scheme: &str) -> bool {
        matches!(scheme, "tcp" | "udp")
    }

    async fn upgrade_client(
        &self,
        _connected: ConnectedTransport<TestTcpSocket>,
        requested_url: Url,
    ) -> anyhow::Result<Box<dyn Tunnel>> {
        let (client, server) = create_ring_tunnel_pair();
        let remote = self.remote.clone();
        self.tasks.lock().unwrap().spawn(async move {
            let _ = remote.add_tunnel_as_server(server).await;
        });
        Ok(Box::new(AddressedRingTunnel {
            inner: client,
            info: crate::proto::common::TunnelInfo {
                tunnel_type: requested_url.scheme().to_owned(),
                remote_addr: Some(requested_url.into()),
                ..Default::default()
            },
        }))
    }
}

fn ipv6_connector(
    results: Vec<(IpAddr, DialResult)>,
    local_ip_list: GetIpListResponse,
) -> (
    Arc<DirectConnectorData<Ipv6DialHost>>,
    Arc<Ipv6PeerProtocol>,
    Attempts,
) {
    let (attempts, receiver) = tokio::sync::mpsc::unbounded_channel();
    let host = Arc::new(Ipv6DialHost {
        results: Mutex::new(results.into_iter().collect()),
        local_ip_list,
        attempts,
    });
    let dns = Arc::new(TestDns);
    let stun = Arc::new(StunInfoCollector::new(
        host.clone(),
        dns.clone(),
        SocketContext::default(),
        Vec::new(),
        Vec::new(),
        Vec::new(),
    ));
    let protocol = Arc::new(Ipv6PeerProtocol {
        remote: peer_manager(),
        tasks: Mutex::new(JoinSet::new()),
    });
    let options = DirectConnectorOptions {
        enable_ipv6: true,
        prefer_ipv6: true,
        ..Default::default()
    };
    let data = Arc::new(DirectConnectorData {
        peer_manager: peer_manager(),
        host,
        protected_tcp_ports: Arc::new(ProtectedTcpPortRegistry::default()),
        stun,
        running_listeners: Arc::new(NoLocalListeners),
        dns,
        protocol: protocol.clone(),
        options,
        listener_blacklist: ExpiringSet::default(),
        peer_blacklist: ExpiringSet::default(),
        ipv6_upgrades: Default::default(),
    });
    (data, protocol, receiver)
}

fn iface_network_v6(ip: Ipv6Addr, prefix_length: u32) -> crate::proto::peer_rpc::InterfaceNetwork {
    crate::proto::peer_rpc::InterfaceNetwork {
        name: "eth0".to_owned(),
        address: Some(IpAddr::V6(ip).into()),
        prefix_length: Some(prefix_length),
    }
}

#[tokio::test(start_paused = true)]
async fn ipv6_cross_subnet_ula_is_tier2_and_never_dialed_when_gua_succeeds() {
    let local_ip_list = GetIpListResponse {
        interface_ipv6s: vec![LOCAL_ULA_SUBNET_A.into()],
        interface_networks: vec![iface_network_v6(LOCAL_ULA_SUBNET_A, 64)],
        ..Default::default()
    };
    let (data, protocol, mut attempts) = ipv6_connector(
        vec![
            (IpAddr::V6(GUA_IP), DialResult::Success),
            (IpAddr::V6(REMOTE_ULA_SUBNET_B), DialResult::Success),
        ],
        local_ip_list,
    );
    let peer_id = protocol.remote.my_peer_id();
    let remote_list = GetIpListResponse {
        interface_ipv6s: vec![REMOTE_ULA_SUBNET_B.into(), GUA_IP.into()],
        listeners: vec![Url::parse("tcp://[::]:11010").unwrap().into()],
        ..Default::default()
    };

    let local_prefixes = data.local_ula_prefixes().await;
    assert_eq!(local_prefixes, vec![(LOCAL_ULA_SUBNET_A, 64)]);
    let tiered = data
        .preferred_ipv6_targets(&remote_list, &local_prefixes)
        .await
        .unwrap();
    assert_eq!(
        tiered.tier1,
        vec![Url::parse(&format!("tcp://[{GUA_IP}]:11010")).unwrap()]
    );
    assert_eq!(
        tiered.tier2,
        vec![Url::parse(&format!("tcp://[{REMOTE_ULA_SUBNET_B}]:11010")).unwrap()]
    );

    data.try_direct_connect_with_ip_list(peer_id, remote_list)
        .await
        .unwrap();

    assert_eq!(attempts.try_recv().unwrap().0.ip(), IpAddr::V6(GUA_IP));
    assert!(
        attempts.try_recv().is_err(),
        "Tier 2 off-link ULA must never be dialed when Tier 1 GUA succeeds"
    );
    assert!(data.has_preferred_ipv6_connection(peer_id, &local_prefixes));

    data.peer_manager.clear_resources().await;
    protocol.remote.clear_resources().await;
}

#[tokio::test]
async fn ipv6_on_link_ula_is_placed_in_tier1_with_prefix_and_slash64_fallback() {
    let remote_list = GetIpListResponse {
        interface_ipv6s: vec![ON_LINK_ULA_PEER_B.into(), LOCAL_ULA_SUBNET_A.into()],
        listeners: vec![Url::parse("tcp://[::]:11010").unwrap().into()],
        ..Default::default()
    };

    // Case 1: exact /64 interface_network matches on-link ULA into Tier 1.
    let (data, protocol, _attempts) = ipv6_connector(
        Vec::new(),
        GetIpListResponse {
            interface_ipv6s: vec![REMOTE_ULA_SUBNET_B.into()],
            interface_networks: vec![iface_network_v6(REMOTE_ULA_SUBNET_B, 64)],
            ..Default::default()
        },
    );
    let prefixes = data.local_ula_prefixes().await;
    let tiered = data
        .preferred_ipv6_targets(&remote_list, &prefixes)
        .await
        .unwrap();
    assert_eq!(
        tiered.tier1,
        vec![Url::parse(&format!("tcp://[{ON_LINK_ULA_PEER_B}]:11010")).unwrap()]
    );
    assert_eq!(
        tiered.tier2,
        vec![Url::parse(&format!("tcp://[{LOCAL_ULA_SUBNET_A}]:11010")).unwrap()]
    );
    data.peer_manager.clear_resources().await;
    protocol.remote.clear_resources().await;

    // Case 2: /128 host route in interface_networks does NOT treat another /64 peer as on-link.
    let (data, protocol, _attempts) = ipv6_connector(
        Vec::new(),
        GetIpListResponse {
            interface_ipv6s: vec![REMOTE_ULA_SUBNET_B.into()],
            interface_networks: vec![iface_network_v6(REMOTE_ULA_SUBNET_B, 128)],
            ..Default::default()
        },
    );
    let prefixes = data.local_ula_prefixes().await;
    let tiered = data
        .preferred_ipv6_targets(&remote_list, &prefixes)
        .await
        .unwrap();
    assert!(tiered.tier1.is_empty());
    assert_eq!(tiered.tier2.len(), 2);
    data.peer_manager.clear_resources().await;
    protocol.remote.clear_resources().await;

    // Case 3: missing IPv6 entries in interface_networks falls back to /64 from interface_ipv6s.
    let (data, protocol, _attempts) = ipv6_connector(
        Vec::new(),
        GetIpListResponse {
            interface_ipv6s: vec![REMOTE_ULA_SUBNET_B.into()],
            ..Default::default()
        },
    );
    let prefixes = data.local_ula_prefixes().await;
    assert_eq!(prefixes, vec![(REMOTE_ULA_SUBNET_B, 64)]);
    let tiered = data
        .preferred_ipv6_targets(&remote_list, &prefixes)
        .await
        .unwrap();
    assert_eq!(
        tiered.tier1,
        vec![Url::parse(&format!("tcp://[{ON_LINK_ULA_PEER_B}]:11010")).unwrap()]
    );
    assert_eq!(
        tiered.tier2,
        vec![Url::parse(&format!("tcp://[{LOCAL_ULA_SUBNET_A}]:11010")).unwrap()]
    );
    data.peer_manager.clear_resources().await;
    protocol.remote.clear_resources().await;
}

#[tokio::test(start_paused = true)]
async fn ipv6_pure_ula_routed_intranet_dials_tier2_immediately_without_delay() {
    let local_ip_list = GetIpListResponse {
        interface_ipv6s: vec![LOCAL_ULA_SUBNET_A.into()],
        interface_networks: vec![iface_network_v6(LOCAL_ULA_SUBNET_A, 64)],
        ..Default::default()
    };
    let (data, protocol, mut attempts) = ipv6_connector(
        vec![(IpAddr::V6(REMOTE_ULA_SUBNET_B), DialResult::Success)],
        local_ip_list,
    );
    let peer_id = protocol.remote.my_peer_id();
    let remote_list = GetIpListResponse {
        interface_ipv6s: vec![REMOTE_ULA_SUBNET_B.into()],
        listeners: vec![Url::parse("tcp://[::]:11010").unwrap().into()],
        ..Default::default()
    };

    let started = tokio::time::Instant::now();
    data.try_direct_connect_with_ip_list(peer_id, remote_list)
        .await
        .unwrap();
    let (addr, at) = attempts.try_recv().unwrap();
    assert_eq!(addr.ip(), IpAddr::V6(REMOTE_ULA_SUBNET_B));
    assert_eq!(
        at - started,
        Duration::ZERO,
        "pure-ULA routed intranet must dial Tier 2 immediately with zero delay"
    );
    assert!(attempts.try_recv().is_err());

    let local_prefixes = data.local_ula_prefixes().await;
    assert!(data.has_ipv6_connection(peer_id));
    assert!(!data.has_preferred_ipv6_connection(peer_id, &local_prefixes));

    data.peer_manager.clear_resources().await;
    protocol.remote.clear_resources().await;
}

#[tokio::test(start_paused = true)]
async fn ipv6_tier1_timeout_falls_back_to_tier2_and_upgrade_retry_only_dials_tier1() {
    let local_ip_list = GetIpListResponse {
        interface_ipv6s: vec![LOCAL_ULA_SUBNET_A.into()],
        interface_networks: vec![iface_network_v6(LOCAL_ULA_SUBNET_A, 64)],
        ..Default::default()
    };
    let (data, protocol, mut attempts) = ipv6_connector(
        vec![
            (IpAddr::V6(GUA_IP), DialResult::Pending),
            (IpAddr::V6(REMOTE_ULA_SUBNET_B), DialResult::Success),
        ],
        local_ip_list,
    );
    let peer_id = protocol.remote.my_peer_id();
    let remote_list = GetIpListResponse {
        interface_ipv6s: vec![REMOTE_ULA_SUBNET_B.into(), GUA_IP.into()],
        listeners: vec![Url::parse("tcp://[::]:11010").unwrap().into()],
        ..Default::default()
    };

    // 1. GUA hangs (blackholed) -> falls back to Tier 2 off-link ULA after IPV6_TIER1_FALLBACK_BUDGET.
    let started = tokio::time::Instant::now();
    data.try_direct_connect_with_ip_list(peer_id, remote_list.clone())
        .await
        .unwrap();
    let (first_addr, first_at) = attempts.try_recv().unwrap();
    let (second_addr, second_at) = attempts.try_recv().unwrap();
    assert_eq!(first_addr.ip(), IpAddr::V6(GUA_IP));
    assert_eq!(first_at - started, Duration::ZERO);
    assert_eq!(second_addr.ip(), IpAddr::V6(REMOTE_ULA_SUBNET_B));
    assert_eq!(second_at - started, IPV6_TIER1_FALLBACK_BUDGET);
    assert!(attempts.try_recv().is_err());

    let local_prefixes = data.local_ula_prefixes().await;
    assert!(data.has_ipv6_connection(peer_id));
    assert!(!data.has_preferred_ipv6_connection(peer_id, &local_prefixes));

    // 2. Upgrade retry while GUA fails: ONLY tries Tier 1, never re-dials Tier 2 off-link ULA.
    data.host
        .results
        .lock()
        .unwrap()
        .insert(IpAddr::V6(GUA_IP), DialResult::Failure);
    data.try_direct_connect_with_ip_list(peer_id, remote_list.clone())
        .await
        .unwrap();
    assert_eq!(attempts.try_recv().unwrap().0.ip(), IpAddr::V6(GUA_IP));
    assert!(
        attempts.try_recv().is_err(),
        "upgrade retry with existing off-link ULA must not re-dial Tier 2"
    );
    assert!(!data.has_preferred_ipv6_connection(peer_id, &local_prefixes));

    // 3. Once GUA recovers, upgrade retry dials Tier 1 and establishes preferred IPv6.
    data.host
        .results
        .lock()
        .unwrap()
        .insert(IpAddr::V6(GUA_IP), DialResult::Success);
    data.try_direct_connect_with_ip_list(peer_id, remote_list.clone())
        .await
        .unwrap();
    assert_eq!(attempts.try_recv().unwrap().0.ip(), IpAddr::V6(GUA_IP));
    assert!(attempts.try_recv().is_err());
    assert!(data.has_preferred_ipv6_connection(peer_id, &local_prefixes));

    // 4. Subsequent call is a no-op once preferred IPv6 is live.
    data.try_direct_connect_with_ip_list(peer_id, remote_list)
        .await
        .unwrap();
    assert!(attempts.try_recv().is_err());

    data.peer_manager.clear_resources().await;
    protocol.remote.clear_resources().await;
}

#[tokio::test(start_paused = true)]
async fn malformed_listener_url_is_ignored_without_panicking() {
    for prefer_ipv6 in [false, true] {
        let (mut data, protocol, mut attempts) =
            connector(DialResult::Success, DialResult::Success);
        Arc::get_mut(&mut data).unwrap().options.prefer_ipv6 = prefer_ipv6;
        let peer_id = protocol.remote.my_peer_id();
        let list = GetIpListResponse {
            interface_ipv4s: vec![INTERFACE_IP.into()],
            listeners: vec![
                crate::proto::common::Url {
                    url: ":::not a valid url:::".to_owned(),
                },
                Url::parse(&format!("tcp://{INTERFACE_IP}:11010"))
                    .unwrap()
                    .into(),
            ],
            ..Default::default()
        };
        data.try_direct_connect_with_ip_list(peer_id, list)
            .await
            .unwrap();
        assert!(data.peer_manager.has_directly_connected_conn(peer_id));
        assert_eq!(
            attempts.try_recv().unwrap().0.ip(),
            IpAddr::V4(INTERFACE_IP)
        );
        stop(&data, &protocol).await;
    }
}

#[tokio::test(start_paused = true)]
async fn enable_ipv6_false_skips_dns_ipv6_and_validates_all_records() {
    struct MultiRecordDns {
        addrs: Vec<IpAddr>,
    }

    #[async_trait]
    impl DnsResolver for MultiRecordDns {
        async fn resolve(&self, query: crate::host::dns::DnsQuery) -> anyhow::Result<Vec<IpAddr>> {
            let filtered = self
                .addrs
                .iter()
                .copied()
                .filter(|ip| match query.context.ip_version {
                    IpVersion::V4 => ip.is_ipv4(),
                    IpVersion::V6 => ip.is_ipv6(),
                    IpVersion::Both => true,
                })
                .collect();
            Ok(filtered)
        }
    }

    let (mut data, protocol, mut attempts) = connector(DialResult::Success, DialResult::Success);
    {
        let inner = Arc::get_mut(&mut data).unwrap();
        inner.options.enable_ipv6 = false;
        inner.options.prefer_ipv6 = false;
        // Put the valid IPv4 first and loopback/IPv6 after it so `addrs.pop()` would have dropped the valid IPv4.
        inner.dns = Arc::new(MultiRecordDns {
            addrs: vec![
                IpAddr::V4(INTERFACE_IP),
                IpAddr::V4(Ipv4Addr::LOCALHOST),
                IpAddr::V6("2408:8207::9".parse().unwrap()),
            ],
        });
    }
    let peer_id = protocol.remote.my_peer_id();
    let list = GetIpListResponse {
        listeners: vec![Url::parse("tcp://multi.example:11010").unwrap().into()],
        ..Default::default()
    };
    let mut candidates = Vec::new();
    data.collect_direct_connect_candidates(
        &list,
        &Url::parse("tcp://multi.example:11010").unwrap(),
        &mut candidates,
    )
    .await;
    assert_eq!(
        candidates,
        vec![Url::parse(&format!("tcp://{INTERFACE_IP}:11010")).unwrap()]
    );

    data.try_direct_connect_with_ip_list(peer_id, list)
        .await
        .unwrap();
    assert!(data.peer_manager.has_directly_connected_conn(peer_id));
    assert_eq!(
        attempts.try_recv().unwrap().0.ip(),
        IpAddr::V4(INTERFACE_IP)
    );
    assert!(attempts.try_recv().is_err());
    stop(&data, &protocol).await;
}

#[tokio::test(start_paused = true)]
async fn prefer_ipv6_preserves_interface_ipv4_head_start_for_literal_ipv4_listeners() {
    let (mut data, protocol, mut attempts) = connector(DialResult::Pending, DialResult::Pending);
    Arc::get_mut(&mut data).unwrap().options.prefer_ipv6 = true;
    let peer_id = protocol.remote.my_peer_id();
    let list = GetIpListResponse {
        interface_ipv4s: vec![INTERFACE_IP.into()],
        public_ipv4: Some(PUBLIC_IP.into()),
        listeners: vec![
            Url::parse(&format!("tcp://{INTERFACE_IP}:11010"))
                .unwrap()
                .into(),
            Url::parse(&format!("tcp://{PUBLIC_IP}:11010"))
                .unwrap()
                .into(),
        ],
        ..Default::default()
    };

    let started = tokio::time::Instant::now();
    let data_task = data.clone();
    let task = tokio::spawn(async move {
        data_task
            .try_direct_connect_with_ip_list(peer_id, list)
            .await
    });

    // Literal IPv4-only tcp:// listeners must NOT trigger IPV6_HEAD_START delay,
    // and interface_ipv4s must still get DIRECT_CONNECT_FALLBACK_DELAY head start over public_ipv4.
    let (first_addr, first_at) = attempts.recv().await.unwrap();
    assert_eq!(first_addr.ip(), IpAddr::V4(INTERFACE_IP));
    assert_eq!(first_at - started, Duration::ZERO);
    assert!(attempts.try_recv().is_err());

    tokio::time::advance(DIRECT_CONNECT_FALLBACK_DELAY).await;
    let (second_addr, second_at) = attempts.recv().await.unwrap();
    assert_eq!(second_addr.ip(), IpAddr::V4(PUBLIC_IP));
    assert_eq!(second_at - started, DIRECT_CONNECT_FALLBACK_DELAY);

    task.abort();
    let _ = task.await;
    stop(&data, &protocol).await;
}
