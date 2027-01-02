//! Multi-host virtual-host routing table, lock-free health-aware round-robin upstream pool,
//! passive failure tracking, and optional active background health probes.

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicUsize, Ordering};
use std::time::Duration;

use arc_swap::ArcSwap;
use haldir_core::{HaldirConfig, ProxyRouteConfig, match_proxy_route_index};
use tokio::sync::watch;
use tracing::{info, warn};

use crate::state::HttpError;

const HEALTH_PROBE_TIMEOUT: Duration = Duration::from_secs(3);

/// One upstream backend endpoint inside a virtual-host route pool.
pub(crate) struct BackendSlot {
    pub(crate) base_url: String,
    pub(crate) base_path: String,
    pub(crate) health_path: Option<String>,
    healthy: AtomicBool,
    consecutive_failures: AtomicU32,
}

impl BackendSlot {
    pub(crate) fn is_healthy(&self) -> bool {
        self.healthy.load(Ordering::Relaxed)
    }

    pub(crate) fn record_success(&self) {
        self.consecutive_failures.store(0, Ordering::Relaxed);
        self.healthy.store(true, Ordering::Relaxed);
    }

    pub(crate) fn record_failure(&self, threshold: u32) {
        let prev = self.consecutive_failures.fetch_add(1, Ordering::Relaxed);
        if prev.saturating_add(1) >= threshold.max(1) {
            self.healthy.store(false, Ordering::Relaxed);
        }
    }
}

struct RoutePool {
    config: ProxyRouteConfig,
    backends: Vec<Arc<BackendSlot>>,
    rr_cursor: AtomicUsize,
}

impl RoutePool {
    fn select_backend(&self) -> Option<Arc<BackendSlot>> {
        let n = self.backends.len();
        if n == 0 {
            return None;
        }
        let start = self.rr_cursor.fetch_add(1, Ordering::Relaxed) % n;
        for offset in 0..n {
            if let Some(slot) = self.backends.get((start + offset) % n)
                && slot.is_healthy()
            {
                return Some(Arc::clone(slot));
            }
        }
        // Fail open across all configured slots when every backend is currently marked unhealthy
        // so transient probe blips cannot lock a site down indefinitely.
        self.backends.get(start).cloned()
    }
}

/// Selected upstream target for one incoming inline request.
pub(crate) struct SelectedUpstream {
    pub(crate) base_url: String,
    pub(crate) base_path: String,
    pub(crate) preserve_host_override: Option<bool>,
    pub(crate) slot: Option<Arc<BackendSlot>>,
    pub(crate) unhealthy_threshold: u32,
}

impl SelectedUpstream {
    pub(crate) fn record_success(&self) {
        if let Some(slot) = &self.slot {
            slot.record_success();
        }
    }

    pub(crate) fn record_failure(&self) {
        if let Some(slot) = &self.slot {
            slot.record_failure(self.unhealthy_threshold);
        }
    }
}

/// Lock-free virtual-host route table supporting zero-downtime `SIGHUP` replacement.
pub(crate) struct RouteTable {
    configs: Vec<ProxyRouteConfig>,
    pools: Vec<RoutePool>,
    unhealthy_threshold: u32,
}

impl RouteTable {
    pub(crate) fn from_config(cfg: &HaldirConfig) -> Result<Self, HttpError> {
        let mut pools = Vec::with_capacity(cfg.http.proxy.routes.len());
        let mut configs = Vec::with_capacity(cfg.http.proxy.routes.len());
        for route in &cfg.http.proxy.routes {
            let mut backends = Vec::with_capacity(route.upstreams.len());
            for raw in &route.upstreams {
                let parsed = reqwest::Url::parse(raw.trim()).map_err(|err| {
                    HttpError::InvalidConfig(format!("invalid proxy route upstream `{raw}`: {err}"))
                })?;
                if !matches!(parsed.scheme(), "http" | "https") {
                    return Err(HttpError::InvalidConfig(format!(
                        "unsupported proxy route upstream scheme '{}'",
                        parsed.scheme()
                    )));
                }
                let base_url = parsed.to_string().trim_end_matches('/').to_owned();
                let base_path = parsed.path().trim_end_matches('/').to_owned();
                backends.push(Arc::new(BackendSlot {
                    base_url,
                    base_path,
                    health_path: route.health_path.clone(),
                    healthy: AtomicBool::new(true),
                    consecutive_failures: AtomicU32::new(0),
                }));
            }
            configs.push(route.clone());
            pools.push(RoutePool {
                config: route.clone(),
                backends,
                rr_cursor: AtomicUsize::new(0),
            });
        }
        Ok(Self {
            configs,
            pools,
            unhealthy_threshold: cfg.http.proxy.unhealthy_threshold,
        })
    }

    pub(crate) fn is_empty(&self) -> bool {
        self.pools.is_empty()
    }

    pub(crate) fn has_https_upstream(&self) -> bool {
        self.pools
            .iter()
            .any(|p| p.backends.iter().any(|b| b.base_url.starts_with("https:")))
    }

    pub(crate) fn resolve(&self, host: Option<&str>) -> Option<SelectedUpstream> {
        let idx = match_proxy_route_index(&self.configs, host)?;
        let pool = self.pools.get(idx)?;
        let slot = pool.select_backend()?;
        Some(SelectedUpstream {
            base_url: slot.base_url.clone(),
            base_path: slot.base_path.clone(),
            preserve_host_override: pool.config.preserve_host,
            slot: Some(slot),
            unhealthy_threshold: self.unhealthy_threshold,
        })
    }

    fn probe_targets(&self) -> Vec<(Arc<BackendSlot>, String)> {
        let mut out = Vec::new();
        for pool in &self.pools {
            for slot in &pool.backends {
                if let Some(hp) = slot.health_path.as_deref() {
                    out.push((Arc::clone(slot), format!("{}{}", slot.base_url, hp)));
                }
            }
        }
        out
    }
}

/// Resolves the active upstream backend for an inline request, honoring multi-host
/// `[[http.proxy.routes]]` first and falling back cleanly to legacy `http.upstream_url`.
pub(crate) fn select_inline_upstream(
    route_table: &ArcSwap<RouteTable>,
    fallback_url: Option<&str>,
    fallback_base_path: &str,
    host: Option<&str>,
) -> Option<SelectedUpstream> {
    let table = route_table.load();
    if !table.is_empty() {
        return table.resolve(host);
    }
    fallback_url.map(|url| SelectedUpstream {
        base_url: url.to_owned(),
        base_path: fallback_base_path.to_owned(),
        preserve_host_override: None,
        slot: None,
        unhealthy_threshold: 3,
    })
}

/// Background active HTTP GET health prober for all routes configured with `health_path`.
pub(crate) async fn run_health_probes(
    route_table: Arc<ArcSwap<RouteTable>>,
    client: reqwest::Client,
    interval_secs: u64,
    mut shutdown_rx: watch::Receiver<bool>,
) -> Result<(), HttpError> {
    let mut ticker = tokio::time::interval(Duration::from_secs(interval_secs.max(2)));
    ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    loop {
        tokio::select! {
            _ = shutdown_rx.changed() => {
                if *shutdown_rx.borrow() {
                    break;
                }
            }
            _ = ticker.tick() => {
                let table = route_table.load();
                let targets = table.probe_targets();
                let threshold = table.unhealthy_threshold;
                drop(table);
                for (slot, url) in targets {
                    let was_healthy = slot.is_healthy();
                    let ok = matches!(
                        tokio::time::timeout(HEALTH_PROBE_TIMEOUT, client.get(&url).send()).await,
                        Ok(Ok(resp)) if resp.status().is_success()
                    );
                    if ok {
                        slot.record_success();
                        if !was_healthy {
                            info!(upstream = %slot.base_url, "proxy backend recovered healthy");
                        }
                    } else {
                        slot.record_failure(threshold);
                        if was_healthy && !slot.is_healthy() {
                            warn!(upstream = %slot.base_url, "proxy backend marked unhealthy");
                        }
                    }
                }
            }
        }
    }
    Ok(())
}
