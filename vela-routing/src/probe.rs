//! Health probing abstraction and periodic/on-demand probe scheduler for `PolicyRouter`.

use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use futures::stream::{FuturesUnordered, StreamExt};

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
    async fn probe(
        &self,
        endpoint: &OutboundEndpointSpec,
        probe_url: &str,
        timeout: Duration,
    ) -> ProbeResult;
}

pub struct ProbeScheduler {
    router: Arc<PolicyRouter>,
    prober: Arc<dyn EndpointProber>,
    timeout: Duration,
}

impl ProbeScheduler {
    pub fn new(router: Arc<PolicyRouter>, prober: Arc<dyn EndpointProber>) -> Self {
        Self {
            router,
            prober,
            timeout: Duration::from_secs(5),
        }
    }

    pub fn with_timeout(mut self, timeout: Duration) -> Self {
        self.timeout = timeout;
        self
    }

    /// Execute an immediate concurrent probe pass for all matching endpoints and update `PolicyRouter`.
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
            .collect();

        let mut tasks = FuturesUnordered::new();
        for ep in targets {
            let prober = self.prober.clone();
            let url = probe_url.clone();
            let timeout = self.timeout;
            tasks.push(async move { prober.probe(&ep, &url, timeout).await });
        }

        while let Some(res) = tasks.next().await {
            self.router
                .update_endpoint_health(&res.endpoint_id, res.alive, res.rtt_ms);
        }

        self.router.runtime_snapshot(false).endpoints
    }
}
