use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};
use std::future::Future;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::sync::{broadcast, Mutex, Notify, RwLock};

pub const MIN_ADAPTIVE_CONCURRENCY: usize = 6;
pub const INITIAL_ADAPTIVE_CONCURRENCY: usize = 16;
pub const MAX_ADAPTIVE_CONCURRENCY: usize = 32;
pub const MAX_FRONT_PROXY_CONCURRENCY: usize = 3;
pub const MAX_DELAY_QUEUE_DEPTH: usize = 2048;
pub const FRESH_CACHE_TTL: Duration = Duration::from_secs(4);
pub const CIRCUIT_BREAKER_THRESHOLD: u32 = 3;
pub const CIRCUIT_BREAKER_COOLDOWN: Duration = Duration::from_secs(12);

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct ProxyTopologyEntry {
    pub name: String,
    #[serde(rename = "type")]
    pub proxy_type: String,
    #[serde(rename = "dialer-proxy", alias = "dialerProxy", default)]
    pub dialer_proxy: String,
    #[serde(default)]
    pub now: String,
    #[serde(default)]
    pub all: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct DelayProbeRequest {
    pub proxy_name: String,
    pub test_url: String,
    pub timeout_ms: u64,
    #[serde(default)]
    pub force: bool,
    #[serde(default)]
    pub interactive: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct DelayProbeResult {
    pub proxy_name: String,
    pub test_url: String,
    pub delay_ms: i32,
    #[serde(default)]
    pub deduplicated: bool,
    #[serde(default)]
    pub cached: bool,
    #[serde(default)]
    pub circuit_broken: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct DelaySchedulerMetrics {
    pub current_concurrency: usize,
    pub inflight_probes: usize,
    pub queued_requests: usize,
    pub total_requests: u64,
    pub executed_probes: u64,
    pub dedup_hits: u64,
    pub cache_hits: u64,
    pub circuit_breaks: u64,
    pub timeout_count: u64,
    pub rejected_queue_full: u64,
    pub last_p95_ms: u64,
}

#[derive(Debug, Clone)]
struct CacheEntry {
    delay_ms: i32,
    recorded_at: Instant,
}

#[derive(Debug, Default)]
struct FrontProxyBreaker {
    consecutive_failures: u32,
    open_until: Option<Instant>,
    inflight: usize,
}

#[derive(Debug)]
struct AdaptiveLimiter {
    limit: AtomicUsize,
    inflight: AtomicUsize,
    notify: Notify,
    window_samples: Mutex<Vec<(u64, bool)>>,
    last_p95_ms: AtomicU64,
}

impl AdaptiveLimiter {
    fn new(initial: usize) -> Self {
        Self {
            limit: AtomicUsize::new(initial.clamp(MIN_ADAPTIVE_CONCURRENCY, MAX_ADAPTIVE_CONCURRENCY)),
            inflight: AtomicUsize::new(0),
            notify: Notify::new(),
            window_samples: Mutex::new(Vec::with_capacity(64)),
            last_p95_ms: AtomicU64::new(0),
        }
    }

    async fn acquire(&self, cancelled: &AtomicBool) -> bool {
        loop {
            if cancelled.load(Ordering::Relaxed) {
                return false;
            }
            let current = self.inflight.load(Ordering::Acquire);
            let limit = self.limit.load(Ordering::Acquire);
            if current < limit {
                if self
                    .inflight
                    .compare_exchange(current, current + 1, Ordering::AcqRel, Ordering::Acquire)
                    .is_ok()
                {
                    return true;
                }
                continue;
            }
            self.notify.notified().await;
        }
    }

    fn release(&self) {
        self.inflight.fetch_sub(1, Ordering::AcqRel);
        self.notify.notify_waiters();
    }

    async fn record_sample(&self, rtt_ms: u64, timed_out: bool, core_open_fds: Option<usize>) {
        let mut samples = self.window_samples.lock().await;
        samples.push((rtt_ms, timed_out));
        if samples.len() < 20 {
            return;
        }
        let total = samples.len();
        let timeouts = samples.iter().filter(|(_, to)| *to).count();
        let mut rtts: Vec<u64> = samples.iter().map(|(ms, _)| *ms).collect();
        rtts.sort_unstable();
        let p95 = rtts[(total * 95 / 100).min(total - 1)];
        samples.clear();
        drop(samples);

        self.last_p95_ms.store(p95, Ordering::Relaxed);
        let fd_pressure = core_open_fds.is_some_and(|fds| fds > 700);
        let current = self.limit.load(Ordering::Acquire);
        let next = if fd_pressure || timeouts * 4 > total || p95 > 3000 {
            // Multiplicative backoff under FD pressure or timeout spikes.
            (current * 3 / 4).max(MIN_ADAPTIVE_CONCURRENCY)
        } else if timeouts * 10 <= total && p95 < 1500 {
            // Additive increase when healthy and fast.
            (current + 2).min(MAX_ADAPTIVE_CONCURRENCY)
        } else {
            current
        };
        if next != current {
            self.limit.store(next, Ordering::Release);
            self.notify.notify_waiters();
        }
    }
}

pub struct DelayScheduler {
    topology: RwLock<HashMap<String, ProxyTopologyEntry>>,
    inflight_flights: Mutex<HashMap<(String, String), broadcast::Sender<DelayProbeResult>>>,
    fresh_cache: RwLock<HashMap<(String, String), CacheEntry>>,
    front_breakers: Mutex<HashMap<String, FrontProxyBreaker>>,
    front_notify: Notify,
    limiter: AdaptiveLimiter,
    queued_requests: AtomicUsize,
    total_requests: AtomicU64,
    executed_probes: AtomicU64,
    dedup_hits: AtomicU64,
    cache_hits: AtomicU64,
    circuit_breaks: AtomicU64,
    timeout_count: AtomicU64,
    rejected_queue_full: AtomicU64,
}

impl DelayScheduler {
    pub fn new() -> Arc<Self> {
        Arc::new(Self {
            topology: RwLock::new(HashMap::new()),
            inflight_flights: Mutex::new(HashMap::new()),
            fresh_cache: RwLock::new(HashMap::new()),
            front_breakers: Mutex::new(HashMap::new()),
            front_notify: Notify::new(),
            limiter: AdaptiveLimiter::new(INITIAL_ADAPTIVE_CONCURRENCY),
            queued_requests: AtomicUsize::new(0),
            total_requests: AtomicU64::new(0),
            executed_probes: AtomicU64::new(0),
            dedup_hits: AtomicU64::new(0),
            cache_hits: AtomicU64::new(0),
            circuit_breaks: AtomicU64::new(0),
            timeout_count: AtomicU64::new(0),
            rejected_queue_full: AtomicU64::new(0),
        })
    }

    pub async fn update_topology(&self, map: HashMap<String, ProxyTopologyEntry>) {
        let mut guard = self.topology.write().await;
        *guard = map;
        drop(guard);
        self.invalidate_cache().await;
    }

    pub async fn invalidate_cache(&self) {
        self.fresh_cache.write().await.clear();
        self.front_breakers.lock().await.clear();
    }

    /// Resolves the terminal shared front proxy (dialer-proxy chain) for rate-limiting & fault isolation.
    pub async fn resolve_front_proxy(&self, proxy_name: &str) -> Option<String> {
        let topo = self.topology.read().await;
        let mut cursor = proxy_name.to_string();
        let mut visited = HashSet::new();
        let mut root_dialer: Option<String> = None;

        while visited.insert(cursor.clone()) {
            let Some(entry) = topo.get(&cursor) else {
                break;
            };
            if !entry.dialer_proxy.is_empty() {
                root_dialer = Some(entry.dialer_proxy.clone());
                cursor = entry.dialer_proxy.clone();
                continue;
            }
            if !entry.now.is_empty() && root_dialer.is_some() {
                root_dialer = Some(entry.now.clone());
                cursor = entry.now.clone();
                continue;
            }
            break;
        }
        root_dialer
    }

    async fn acquire_front_slot(&self, front: &str, cancelled: &AtomicBool) -> Result<(), bool> {
        loop {
            if cancelled.load(Ordering::Relaxed) {
                return Err(false);
            }
            let now = Instant::now();
            let mut map = self.front_breakers.lock().await;
            let state = map.entry(front.to_string()).or_default();
            if let Some(until) = state.open_until {
                if now < until {
                    return Err(true);
                }
                // Half-open recovery probe.
                state.open_until = None;
                state.consecutive_failures = 0;
            }
            if state.inflight < MAX_FRONT_PROXY_CONCURRENCY {
                state.inflight += 1;
                return Ok(());
            }
            drop(map);
            self.front_notify.notified().await;
        }
    }

    async fn release_front_slot(&self, front: &str, succeeded: bool) {
        let mut map = self.front_breakers.lock().await;
        let state = map.entry(front.to_string()).or_default();
        state.inflight = state.inflight.saturating_sub(1);
        if succeeded {
            state.consecutive_failures = 0;
            state.open_until = None;
        } else {
            state.consecutive_failures += 1;
            if state.consecutive_failures >= CIRCUIT_BREAKER_THRESHOLD {
                state.open_until = Some(Instant::now() + CIRCUIT_BREAKER_COOLDOWN);
            }
        }
        drop(map);
        self.front_notify.notify_waiters();
    }

    pub async fn probe_one<F, Fut>(
        &self,
        req: DelayProbeRequest,
        core_open_fds: Option<usize>,
        cancelled: &AtomicBool,
        executor: F,
    ) -> DelayProbeResult
    where
        F: FnOnce(DelayProbeRequest) -> Fut,
        Fut: Future<Output = i32>,
    {
        self.total_requests.fetch_add(1, Ordering::Relaxed);
        let key = (req.proxy_name.clone(), req.test_url.clone());

        if !req.force {
            let cache = self.fresh_cache.read().await;
            if let Some(entry) = cache.get(&key) {
                if entry.recorded_at.elapsed() <= FRESH_CACHE_TTL {
                    self.cache_hits.fetch_add(1, Ordering::Relaxed);
                    return DelayProbeResult {
                        proxy_name: req.proxy_name,
                        test_url: req.test_url,
                        delay_ms: entry.delay_ms,
                        deduplicated: false,
                        cached: true,
                        circuit_broken: false,
                    };
                }
            }
        }

        // Bounded queue protection unless interactive single-node probe.
        if !req.interactive && self.queued_requests.load(Ordering::Relaxed) >= MAX_DELAY_QUEUE_DEPTH {
            self.rejected_queue_full.fetch_add(1, Ordering::Relaxed);
            return DelayProbeResult {
                proxy_name: req.proxy_name,
                test_url: req.test_url,
                delay_ms: -2,
                deduplicated: false,
                cached: false,
                circuit_broken: false,
            };
        }

        // Singleflight deduplication across overlapping groups.
        let mut existing_rx = {
            let mut flights = self.inflight_flights.lock().await;
            if let Some(tx) = flights.get(&key) {
                Some(tx.subscribe())
            } else {
                let (tx, _) = broadcast::channel(1);
                flights.insert(key.clone(), tx);
                None
            }
        };

        if let Some(ref mut rx) = existing_rx {
            self.dedup_hits.fetch_add(1, Ordering::Relaxed);
            if let Ok(mut res) = rx.recv().await {
                res.deduplicated = true;
                return res;
            }
        }

        self.queued_requests.fetch_add(1, Ordering::Relaxed);
        let front_proxy = self.resolve_front_proxy(&req.proxy_name).await;
        let mut front_acquired = false;
        let mut result = DelayProbeResult {
            proxy_name: req.proxy_name.clone(),
            test_url: req.test_url.clone(),
            delay_ms: -2,
            deduplicated: false,
            cached: false,
            circuit_broken: false,
        };

        if let Some(ref front) = front_proxy {
            match self.acquire_front_slot(front, cancelled).await {
                Ok(()) => front_acquired = true,
                Err(broken) => {
                    if broken {
                        self.circuit_breaks.fetch_add(1, Ordering::Relaxed);
                        result.circuit_broken = true;
                        result.delay_ms = -1;
                    }
                    self.queued_requests.fetch_sub(1, Ordering::Relaxed);
                    self.finish_flight(&key, result.clone()).await;
                    return result;
                }
            }
        }

        let acquired = self.limiter.acquire(cancelled).await;
        self.queued_requests.fetch_sub(1, Ordering::Relaxed);

        if acquired {
            self.executed_probes.fetch_add(1, Ordering::Relaxed);
            let started = Instant::now();
            let timeout = Duration::from_millis(req.timeout_ms.max(200));
            let delay_ms = match tokio::time::timeout(timeout + Duration::from_millis(250), executor(req.clone())).await {
                Ok(val) => val,
                Err(_) => -1,
            };
            let elapsed_ms = started.elapsed().as_millis() as u64;
            let timed_out = delay_ms == -1;
            if timed_out {
                self.timeout_count.fetch_add(1, Ordering::Relaxed);
            }
            if delay_ms > 0 {
                self.fresh_cache.write().await.insert(
                    key.clone(),
                    CacheEntry {
                        delay_ms,
                        recorded_at: Instant::now(),
                    },
                );
            }
            result.delay_ms = delay_ms;
            self.limiter.release();
            self.limiter
                .record_sample(elapsed_ms, timed_out, core_open_fds)
                .await;
            if let Some(ref front) = front_proxy {
                if front_acquired {
                    self.release_front_slot(front, delay_ms > 0).await;
                }
            }
        } else if let Some(ref front) = front_proxy {
            if front_acquired {
                self.release_front_slot(front, true).await;
            }
        }

        self.finish_flight(&key, result.clone()).await;
        result
    }

    async fn finish_flight(&self, key: &(String, String), result: DelayProbeResult) {
        let mut flights = self.inflight_flights.lock().await;
        if let Some(tx) = flights.remove(key) {
            let _ = tx.send(result);
        }
    }

    pub async fn run_batch<F, Fut>(
        self: &Arc<Self>,
        requests: Vec<DelayProbeRequest>,
        core_open_fds: Option<usize>,
        cancelled: Arc<AtomicBool>,
        executor: Arc<F>,
    ) -> Vec<DelayProbeResult>
    where
        F: Fn(DelayProbeRequest) -> Fut + Send + Sync + 'static,
        Fut: Future<Output = i32> + Send + 'static,
    {
        let mut handles = Vec::with_capacity(requests.len());
        for req in requests {
            let scheduler = Arc::clone(self);
            let cancel = Arc::clone(&cancelled);
            let exec = Arc::clone(&executor);
            handles.push(tokio::spawn(async move {
                scheduler
                    .probe_one(req, core_open_fds, &cancel, move |r| exec(r))
                    .await
            }));
        }
        let mut out = Vec::with_capacity(handles.len());
        for h in handles {
            if let Ok(res) = h.await {
                out.push(res);
            }
        }
        out
    }

    pub fn metrics(&self) -> DelaySchedulerMetrics {
        DelaySchedulerMetrics {
            current_concurrency: self.limiter.limit.load(Ordering::Relaxed),
            inflight_probes: self.limiter.inflight.load(Ordering::Relaxed),
            queued_requests: self.queued_requests.load(Ordering::Relaxed),
            total_requests: self.total_requests.load(Ordering::Relaxed),
            executed_probes: self.executed_probes.load(Ordering::Relaxed),
            dedup_hits: self.dedup_hits.load(Ordering::Relaxed),
            cache_hits: self.cache_hits.load(Ordering::Relaxed),
            circuit_breaks: self.circuit_breaks.load(Ordering::Relaxed),
            timeout_count: self.timeout_count.load(Ordering::Relaxed),
            rejected_queue_full: self.rejected_queue_full.load(Ordering::Relaxed),
            last_p95_ms: self.limiter.last_p95_ms.load(Ordering::Relaxed),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    #[tokio::test]
    async fn deduplicates_overlapping_groups_and_isolates_broken_front_proxy() {
        let sched = DelayScheduler::new();
        let mut topo = HashMap::new();
        topo.insert(
            "住宅前置控制".to_string(),
            ProxyTopologyEntry {
                name: "住宅前置控制".to_string(),
                proxy_type: "Selector".to_string(),
                dialer_proxy: String::new(),
                now: "broken-front".to_string(),
                all: vec!["broken-front".to_string()],
            },
        );
        topo.insert(
            "residential-jp".to_string(),
            ProxyTopologyEntry {
                name: "residential-jp".to_string(),
                proxy_type: "Http".to_string(),
                dialer_proxy: "住宅前置控制".to_string(),
                now: String::new(),
                all: vec![],
            },
        );
        for i in 0..40 {
            topo.insert(
                format!("cf-{i}"),
                ProxyTopologyEntry {
                    name: format!("cf-{i}"),
                    proxy_type: "Trojan".to_string(),
                    dialer_proxy: String::new(),
                    now: String::new(),
                    all: vec![],
                },
            );
        }
        sched.update_topology(topo).await;

        let exec_counts: Arc<Mutex<HashMap<String, usize>>> = Arc::new(Mutex::new(HashMap::new()));
        let exec_counts_ref = Arc::clone(&exec_counts);
        let exec = Arc::new(move |req: DelayProbeRequest| {
            let counts = Arc::clone(&exec_counts_ref);
            async move {
                {
                    let mut guard = counts.lock().await;
                    *guard.entry(req.proxy_name.clone()).or_insert(0) += 1;
                }
                if req.proxy_name == "residential-jp" {
                    tokio::time::sleep(Duration::from_millis(5)).await;
                    return -1; // broken front proxy causes timeouts
                }
                tokio::time::sleep(Duration::from_millis(4)).await;
                35
            }
        });

        // 1. Overlapping groups request the same cf-0..cf-39 simultaneously -> deduplicated!
        let mut batch = Vec::new();
        for _group in 0..6 {
            for i in 0..40 {
                batch.push(DelayProbeRequest {
                    proxy_name: format!("cf-{i}"),
                    test_url: "https://www.gstatic.com/generate_204".to_string(),
                    timeout_ms: 1000,
                    force: false,
                    interactive: false,
                });
            }
        }
        let cancel = Arc::new(AtomicBool::new(false));
        let results = sched.run_batch(batch, Some(64), Arc::clone(&cancel), Arc::clone(&exec)).await;
        assert_eq!(results.len(), 240);
        assert!(results.iter().all(|r| r.delay_ms == 35));
        let counts = exec_counts.lock().await;
        assert_eq!(counts.get("cf-0").copied().unwrap_or(0), 1);
        drop(counts);
        assert!(sched.metrics().dedup_hits + sched.metrics().cache_hits >= 200);

        // 2. Trip circuit breaker on residential-jp's broken front proxy without affecting cf-* nodes.
        for _ in 0..CIRCUIT_BREAKER_THRESHOLD {
            let r = sched
                .probe_one(
                    DelayProbeRequest {
                        proxy_name: "residential-jp".to_string(),
                        test_url: "https://www.gstatic.com/generate_204".to_string(),
                        timeout_ms: 500,
                        force: true,
                        interactive: false,
                    },
                    Some(64),
                    &cancel,
                    |r| exec(r),
                )
                .await;
            assert_eq!(r.delay_ms, -1);
        }
        let broken = sched
            .probe_one(
                DelayProbeRequest {
                    proxy_name: "residential-jp".to_string(),
                    test_url: "https://www.gstatic.com/generate_204".to_string(),
                    timeout_ms: 500,
                    force: true,
                    interactive: false,
                },
                Some(64),
                &cancel,
                |r| exec(r),
            )
            .await;
        assert!(broken.circuit_broken, "expected shared front proxy circuit breaker to trip");

        // Independent cf-1 node remains completely healthy.
        let independent = sched
            .probe_one(
                DelayProbeRequest {
                    proxy_name: "cf-1".to_string(),
                    test_url: "https://www.gstatic.com/generate_204".to_string(),
                    timeout_ms: 500,
                    force: true,
                    interactive: false,
                },
                Some(64),
                &cancel,
                |r| exec(r),
            )
            .await;
        assert_eq!(independent.delay_ms, 35);
        assert!(!independent.circuit_broken);
    }

    #[tokio::test]
    async fn stress_tests_100_500_1000_nodes_and_100_consecutive_rounds() {
        let sched = DelayScheduler::new();
        let cancel = Arc::new(AtomicBool::new(false));
        let exec = Arc::new(|req: DelayProbeRequest| async move {
            if req.proxy_name.ends_with('9') {
                tokio::time::sleep(Duration::from_millis(2)).await;
                -1
            } else {
                18
            }
        });

        for scale in [100usize, 500, 1000] {
            let reqs: Vec<_> = (0..scale)
                .map(|i| DelayProbeRequest {
                    proxy_name: format!("node-{i}"),
                    test_url: "https://www.gstatic.com/generate_204".to_string(),
                    timeout_ms: 1000,
                    force: true,
                    interactive: false,
                })
                .collect();
            let res = sched.run_batch(reqs, Some(80), Arc::clone(&cancel), Arc::clone(&exec)).await;
            assert_eq!(res.len(), scale);
        }

        // 100 consecutive full-sweep rounds over 120 nodes (with 2x overlapping groups = 240 reqs/round).
        for round in 0..100 {
            let mut reqs = Vec::with_capacity(240);
            for _dup in 0..2 {
                for i in 0..120 {
                    reqs.push(DelayProbeRequest {
                        proxy_name: format!("round-node-{i}"),
                        test_url: "https://www.gstatic.com/generate_204".to_string(),
                        timeout_ms: 800,
                        force: round % 2 == 0,
                        interactive: false,
                    });
                }
            }
            let res = sched.run_batch(reqs, Some(80), Arc::clone(&cancel), Arc::clone(&exec)).await;
            assert_eq!(res.len(), 240);
        }

        let metrics = sched.metrics();
        assert_eq!(metrics.inflight_probes, 0);
        assert_eq!(metrics.queued_requests, 0);
        assert!(metrics.dedup_hits + metrics.cache_hits > 5000);
    }
}
