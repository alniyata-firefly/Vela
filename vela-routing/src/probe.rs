//! Health probing abstraction and periodic/on-demand probe scheduler for `PolicyRouter`.

use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use futures::stream::{FuturesUnordered, StreamExt};
use tokio::sync::Semaphore;

use crate::model::OutboundEndpointSpec;
use crate::policy_router::{EndpointRuntimeSnapshot, PolicyRouter};

#[derive(Clone, Debug)]
pub struct ProbeResult {
    pub endpoint_id: String,
    pub alive: bool,
    pub rtt_ms: Option<u32>,
}

/// Platform/runtime-provided endpoint prober (e.g. HTTP 204 over native L3 tunnel or external L4 outbound).
#[async_trait]
pub trait EndpointProber: Send + Sync + 'static {
    /// Whether this prober handles `endpoint` (e.g., `CompatEndpointProber` only probes
    /// `OutboundKind::External` endpoints and leaves `OutboundKind::VelaNative` untouched so
    /// native REALITY tunnel RTT is never overwritten by a direct HTTP probe).
    fn supports_endpoint(&self, _endpoint: &OutboundEndpointSpec) -> bool {
        true
    }

    async fn probe(
        &self,
        endpoint: &OutboundEndpointSpec,
        probe_url: &str,
        timeout: Duration,
    ) -> ProbeResult;
}

#[cfg(any(target_os = "android", target_os = "ios"))]
const DEFAULT_MAX_CONCURRENT_PROBES: usize = 12;
#[cfg(not(any(target_os = "android", target_os = "ios")))]
const DEFAULT_MAX_CONCURRENT_PROBES: usize = 24;

pub struct ProbeScheduler {
    router: Arc<PolicyRouter>,
    prober: Arc<dyn EndpointProber>,
    timeout: Duration,
    max_concurrency: usize,
}

impl ProbeScheduler {
    pub fn new(router: Arc<PolicyRouter>, prober: Arc<dyn EndpointProber>) -> Self {
        Self {
            router,
            prober,
            timeout: Duration::from_secs(3),
            max_concurrency: DEFAULT_MAX_CONCURRENT_PROBES,
        }
    }

    pub fn with_timeout(mut self, timeout: Duration) -> Self {
        self.timeout = timeout;
        self
    }

    pub fn with_concurrency(mut self, max_concurrency: usize) -> Self {
        self.max_concurrency = max_concurrency.max(1);
        self
    }

    /// Execute an immediate bounded-concurrency probe pass for all matching endpoints and update `PolicyRouter`.
    pub async fn probe_now(
        &self,
        group_filter: Option<&str>,
        endpoint_filter: Option<&str>,
    ) -> Vec<EndpointRuntimeSnapshot> {
        let bundle = self.router.bundle_snapshot();
        let probe_url = group_filter
            .and_then(|name| bundle.groups.iter().find(|g| g.name == name))
            .or_else(|| bundle.groups.first())
            .map(|g| g.probe_url.clone())
            .unwrap_or_else(crate::model::default_probe_url);

        let targets: Vec<OutboundEndpointSpec> = bundle
            .endpoints
            .into_iter()
            .filter(|ep| ep.enabled)
            .filter(|ep| endpoint_filter.is_none_or(|id| ep.id == id))
            .filter(|ep| self.prober.supports_endpoint(ep))
            .collect();

        let sem = Arc::new(Semaphore::new(self.max_concurrency));
        let mut tasks = FuturesUnordered::new();
        for ep in targets {
            let prober = self.prober.clone();
            let url = probe_url.clone();
            let timeout = self.timeout;
            let sem = sem.clone();
            tasks.push(async move {
                let _permit = sem.acquire_owned().await;
                prober.probe(&ep, &url, timeout).await
            });
        }

        while let Some(res) = tasks.next().await {
            self.router
                .update_endpoint_health(&res.endpoint_id, res.alive, res.rtt_ms);
        }

        self.router.runtime_snapshot(false).endpoints
    }
}
