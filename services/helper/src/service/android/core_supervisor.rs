use crate::service::android::auth::{
    app_ipc_file_path, constant_time_eq, generate_hex_token, is_valid_local_headers,
    load_package_uids, resolve_package_uid, verify_loopback_peer, write_ipc_config_file,
    IpcConfig, DEFAULT_CONTROL_PORT, DEFAULT_PACKAGE_NAME, DEFAULT_RPC_PORT, PACKAGES_LIST_PATH,
    PROTOCOL_VERSION, TOKEN_HEADER,
};
use crate::service::android::delay_scheduler::{
    DelayProbeRequest, DelayScheduler, DelaySchedulerMetrics, ProxyTopologyEntry,
};
use crate::service::android::netlink_route::{
    apply_tun_routes, count_managed_rules, flush_all_rules, resolve_target_uids, AppFilterMode,
    TunRouteSpec,
};
use crate::service::android::network_monitor::{
    read_active_uplink_interface, read_android_dns_servers, spawn_netlink_watcher,
};
use crate::service::hub::{sha256_file, EXPECTED_CORE_SHA256};
use anyhow::{anyhow, bail, Context, Result};
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, VecDeque};
use std::fs::{self, File};
use std::io::{BufRead, BufReader};
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};
use std::sync::{Arc, Mutex as StdMutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UnixListener};
use tokio::sync::{broadcast, mpsc, oneshot, Mutex, RwLock};
use warp::http::StatusCode;
use warp::{Filter, Rejection, Reply};

const MAX_FRAME_SIZE: usize = 64 * 1024 * 1024;
const CORE_READY_TIMEOUT: Duration = Duration::from_secs(10);
const RPC_INTERNAL_TIMEOUT: Duration = Duration::from_secs(20);
const LOG_BUFFER_CAPACITY: usize = 200;

#[derive(Debug, Clone)]
pub struct DaemonPaths {
    pub base_dir: PathBuf,
    pub core_bin: PathBuf,
    pub packages_list: PathBuf,
    pub ipc_file: PathBuf,
    pub expected_core_sha256: String,
    pub skip_uid_check: bool,
    pub control_port: u16,
    pub rpc_port: u16,
}

impl DaemonPaths {
    pub fn android_default() -> Self {
        let exe_dir = std::env::current_exe()
            .ok()
            .and_then(|p| p.parent().map(Path::to_path_buf))
            .unwrap_or_else(|| PathBuf::from("/data/adb/modules/flclash_root/bin"));
        let base_dir = PathBuf::from(
            std::env::var("FLCLASH_ROOT_DIR")
                .unwrap_or_else(|_| "/data/adb/flclash-root".to_string()),
        );
        let core_bin = std::env::var("FLCLASH_CORE_BIN")
            .map(PathBuf::from)
            .unwrap_or_else(|_| exe_dir.join("FlClashCore"));
        let control_port = std::env::var("FLCLASH_CONTROL_PORT")
            .ok()
            .and_then(|v| v.parse().ok())
            .unwrap_or(DEFAULT_CONTROL_PORT);
        let rpc_port = std::env::var("FLCLASH_RPC_PORT")
            .ok()
            .and_then(|v| v.parse().ok())
            .unwrap_or(DEFAULT_RPC_PORT);
        Self {
            base_dir,
            core_bin,
            packages_list: PathBuf::from(PACKAGES_LIST_PATH),
            ipc_file: app_ipc_file_path(DEFAULT_PACKAGE_NAME),
            expected_core_sha256: EXPECTED_CORE_SHA256.to_string(),
            skip_uid_check: false,
            control_port,
            rpc_port,
        }
    }

    pub fn run_dir(&self) -> PathBuf {
        self.base_dir.join("run")
    }

    pub fn runtime_dir(&self) -> PathBuf {
        self.base_dir.join("runtime")
    }

    pub fn logs_dir(&self) -> PathBuf {
        self.base_dir.join("logs")
    }

    pub fn core_sock_path(&self) -> PathBuf {
        self.run_dir().join("core.sock")
    }

    pub fn pid_file_path(&self) -> PathBuf {
        self.run_dir().join("daemon.pid")
    }

    pub fn root_config_path(&self) -> PathBuf {
        self.runtime_dir().join("root_config.json")
    }

    pub fn selected_map_path(&self) -> PathBuf {
        self.runtime_dir().join("selected.json")
    }

    pub fn ipc_meta_path(&self) -> PathBuf {
        self.run_dir().join("ipc_meta.json")
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PersistentRootState {
    pub enabled: bool,
    pub auto_start: bool,
    pub home_dir: Option<String>,
    pub config_path: Option<String>,
    pub sdk_version: i32,
    pub tun: TunRouteSpec,
}

impl Default for PersistentRootState {
    fn default() -> Self {
        Self {
            enabled: false,
            auto_start: true,
            home_dir: None,
            config_path: None,
            sdk_version: 35,
            tun: TunRouteSpec::default(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DaemonStatus {
    pub daemon_pid: u32,
    pub core_pid: Option<u32>,
    pub core_running: bool,
    pub core_connected: bool,
    pub tun_active: bool,
    pub tun_device: String,
    pub ipv6: bool,
    pub auto_start: bool,
    pub enabled: bool,
    pub started_at_ms: u64,
    pub route_rule_count: usize,
    pub active_uplink: Option<String>,
    pub active_dns: Vec<String>,
    pub core_open_fds: Option<usize>,
    pub app_filter_mode: AppFilterMode,
    pub app_filter_count: usize,
    pub restart_count: u32,
    pub last_error: Option<String>,
    pub delay_metrics: DelaySchedulerMetrics,
}

#[derive(Debug, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct StartControlRequest {
    #[serde(default)]
    pub home_dir: Option<String>,
    #[serde(default)]
    pub config_path: Option<String>,
    #[serde(default)]
    pub sdk_version: Option<i32>,
    #[serde(default)]
    pub tun: Option<TunRouteSpec>,
    #[serde(default)]
    pub apply_routes: Option<bool>,
}

#[derive(Debug, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct StopControlRequest {
    #[serde(default)]
    pub keep_core: bool,
}

#[derive(Debug, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct StateSyncRequest {
    #[serde(default)]
    pub auto_start: Option<bool>,
    #[serde(default)]
    pub home_dir: Option<String>,
    #[serde(default)]
    pub config_path: Option<String>,
    #[serde(default)]
    pub sdk_version: Option<i32>,
    #[serde(default)]
    pub tun: Option<TunRouteSpec>,
    #[serde(default)]
    pub selected_map: Option<HashMap<String, String>>,
    #[serde(default)]
    pub selected_group: Option<String>,
    #[serde(default)]
    pub selected_proxy: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct BatchDelayRequest {
    pub requests: Vec<DelayProbeRequest>,
}

#[derive(Debug, Serialize, Deserialize)]
struct MethodCallWire {
    #[serde(skip_serializing_if = "Option::is_none")]
    id: Option<String>,
    method: String,
    arguments: serde_json::Value,
}

#[derive(Debug, Serialize, Deserialize)]
struct MethodResponseWire {
    #[serde(default)]
    id: Option<String>,
    #[serde(default)]
    result: serde_json::Value,
    #[serde(default)]
    error: Option<serde_json::Value>,
    #[serde(default)]
    file: Option<String>,
}

#[derive(Debug, Deserialize)]
struct RpcHandshake {
    token: String,
    #[serde(rename = "protocolVersion")]
    protocol_version: u32,
}

struct CoreProcessState {
    child: Option<Child>,
    core_pid: Option<u32>,
    writer: Option<mpsc::UnboundedSender<Vec<u8>>>,
    connected: bool,
    started_at_ms: u64,
}

impl Default for CoreProcessState {
    fn default() -> Self {
        Self {
            child: None,
            core_pid: None,
            writer: None,
            connected: false,
            started_at_ms: 0,
        }
    }
}

pub struct RootDaemon {
    pub paths: DaemonPaths,
    pub token: String,
    app_uid: AtomicU32,
    pub delay_scheduler: Arc<DelayScheduler>,
    state: RwLock<PersistentRootState>,
    selected_map: RwLock<HashMap<String, String>>,
    core: Mutex<CoreProcessState>,
    pending_rpc: Mutex<HashMap<String, oneshot::Sender<Vec<u8>>>>,
    event_tx: broadcast::Sender<Vec<u8>>,
    logs: StdMutex<VecDeque<String>>,
    tun_active: AtomicBool,
    active_uplink: RwLock<Option<String>>,
    active_dns: RwLock<Vec<String>>,
    last_error: RwLock<Option<String>>,
    restart_count: AtomicU32,
    internal_seq: AtomicU64,
    shutting_down: AtomicBool,
    intentional_stop: AtomicBool,
    ipc_provisioned: AtomicBool,
}

impl RootDaemon {
    pub fn new(paths: DaemonPaths) -> Result<Arc<Self>> {
        fs::create_dir_all(paths.run_dir())?;
        fs::create_dir_all(paths.runtime_dir())?;
        fs::create_dir_all(paths.logs_dir())?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = fs::set_permissions(&paths.base_dir, fs::Permissions::from_mode(0o700));
            let _ = fs::set_permissions(paths.run_dir(), fs::Permissions::from_mode(0o700));
        }

        let token = generate_hex_token()?;
        let app_uid = AtomicU32::new(
            resolve_package_uid(DEFAULT_PACKAGE_NAME, &paths.packages_list).unwrap_or(0),
        );
        let state = Self::load_persistent_state(&paths);
        let selected_map = Self::load_selected_map(&paths);
        let (event_tx, _) = broadcast::channel(512);

        let daemon = Arc::new(Self {
            paths,
            token,
            app_uid,
            delay_scheduler: DelayScheduler::new(),
            state: RwLock::new(state),
            selected_map: RwLock::new(selected_map),
            core: Mutex::new(CoreProcessState::default()),
            pending_rpc: Mutex::new(HashMap::new()),
            event_tx,
            logs: StdMutex::new(VecDeque::with_capacity(LOG_BUFFER_CAPACITY)),
            tun_active: AtomicBool::new(false),
            active_uplink: RwLock::new(None),
            active_dns: RwLock::new(Vec::new()),
            last_error: RwLock::new(None),
            restart_count: AtomicU32::new(0),
            internal_seq: AtomicU64::new(1),
            shutting_down: AtomicBool::new(false),
            intentional_stop: AtomicBool::new(false),
            ipc_provisioned: AtomicBool::new(false),
        });

        daemon.write_ipc_metadata();
        let _ = fs::write(daemon.paths.pid_file_path(), format!("{}\n", std::process::id()));
        Ok(daemon)
    }

    fn load_persistent_state(paths: &DaemonPaths) -> PersistentRootState {
        fs::read_to_string(paths.root_config_path())
            .ok()
            .and_then(|s| serde_json::from_str(&s).ok())
            .unwrap_or_default()
    }

    fn save_persistent_state(&self, state: &PersistentRootState) {
        if let Ok(json) = serde_json::to_string_pretty(state) {
            let tmp = self.paths.root_config_path().with_extension("json.tmp");
            if fs::write(&tmp, json.as_bytes()).is_ok() {
                let _ = fs::rename(&tmp, self.paths.root_config_path());
            }
        }
    }

    fn load_selected_map(paths: &DaemonPaths) -> HashMap<String, String> {
        fs::read_to_string(paths.selected_map_path())
            .ok()
            .and_then(|s| serde_json::from_str(&s).ok())
            .unwrap_or_default()
    }

    fn save_selected_map(&self, map: &HashMap<String, String>) {
        if let Ok(json) = serde_json::to_string_pretty(map) {
            let tmp = self.paths.selected_map_path().with_extension("json.tmp");
            if fs::write(&tmp, json.as_bytes()).is_ok() {
                let _ = fs::rename(&tmp, self.paths.selected_map_path());
            }
        }
    }

    pub fn current_app_uid(&self) -> Option<u32> {
        let uid = self.app_uid.load(Ordering::Acquire);
        (uid > 0).then_some(uid)
    }

    pub fn refresh_app_uid(&self) -> Option<u32> {
        let resolved = resolve_package_uid(DEFAULT_PACKAGE_NAME, &self.paths.packages_list);
        if let Some(uid) = resolved {
            self.app_uid.store(uid, Ordering::Release);
            Some(uid)
        } else {
            self.current_app_uid()
        }
    }

    pub fn write_ipc_metadata(&self) {
        let app_uid = self.refresh_app_uid();
        let cfg = IpcConfig {
            control_port: self.paths.control_port,
            rpc_port: self.paths.rpc_port,
            token: self.token.clone(),
            protocol_version: PROTOCOL_VERSION,
            package_name: DEFAULT_PACKAGE_NAME.to_string(),
            app_uid,
        };
        let _ = write_ipc_config_file(&self.paths.ipc_meta_path(), &cfg, None);
        if let Err(err) = write_ipc_config_file(&self.paths.ipc_file, &cfg, app_uid) {
            self.ipc_provisioned.store(false, Ordering::Release);
            self.push_log(format!("deferred app IPC config write: {err}"));
        } else {
            self.ipc_provisioned.store(true, Ordering::Release);
        }
        let dev_ipc = app_ipc_file_path(&format!("{DEFAULT_PACKAGE_NAME}.dev"));
        if dev_ipc.parent().is_some_and(Path::exists) {
            let dev_uid = resolve_package_uid(&format!("{DEFAULT_PACKAGE_NAME}.dev"), &self.paths.packages_list)
                .or(app_uid);
            let _ = write_ipc_config_file(&dev_ipc, &cfg, dev_uid);
        }
    }

    pub fn push_log(&self, msg: impl Into<String>) {
        let line = format!("[{}] {}", now_ms(), msg.into());
        if let Ok(mut guard) = self.logs.lock() {
            while guard.len() >= LOG_BUFFER_CAPACITY {
                guard.pop_front();
            }
            guard.push_back(line);
        }
    }

    pub fn get_logs_text(&self) -> String {
        self.logs
            .lock()
            .map(|g| g.iter().cloned().collect::<Vec<_>>().join("\n"))
            .unwrap_or_default()
    }

    fn verify_core_binary(&self) -> Result<()> {
        if !self.paths.core_bin.exists() {
            bail!("Core binary missing at {}", self.paths.core_bin.display());
        }
        if !self.paths.expected_core_sha256.is_empty() {
            let mut file = File::open(&self.paths.core_bin)
                .with_context(|| format!("open {}", self.paths.core_bin.display()))?;
            let actual = sha256_file(&mut file)?;
            if !actual.eq_ignore_ascii_case(&self.paths.expected_core_sha256) {
                bail!(
                    "Core SHA256 mismatch: expected {}, got {}",
                    self.paths.expected_core_sha256,
                    actual
                );
            }
        }
        Ok(())
    }

    fn ensure_android_tun_device(&self) {
        #[cfg(target_os = "android")]
        {
            let net_tun = Path::new("/dev/net/tun");
            let dev_tun = Path::new("/dev/tun");
            if !net_tun.exists() && dev_tun.exists() {
                let _ = fs::create_dir_all("/dev/net");
                let _ = std::os::unix::fs::symlink(dev_tun, net_tun);
            }
        }
    }

    pub async fn ensure_core_running(self: &Arc<Self>) -> Result<u32> {
        {
            let guard = self.core.lock().await;
            if guard.connected {
                if let Some(pid) = guard.core_pid {
                    return Ok(pid);
                }
            }
        }

        self.verify_core_binary()?;
        self.ensure_android_tun_device();
        self.intentional_stop.store(false, Ordering::Release);

        let sock_path = self.paths.core_sock_path();
        if sock_path.exists() {
            let _ = fs::remove_file(&sock_path);
        }
        let listener = UnixListener::bind(&sock_path)
            .with_context(|| format!("bind {}", sock_path.display()))?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = fs::set_permissions(&sock_path, fs::Permissions::from_mode(0o600));
        }

        let mut cmd = Command::new(&self.paths.core_bin);
        cmd.arg(&sock_path)
            .env("FLCLASH_ANDROID_ROOT", "1")
            .stdout(Stdio::null())
            .stderr(Stdio::piped());
        if let Some(mod_dir) = self.paths.core_bin.parent().and_then(|p| p.parent()) {
            let ca_file = mod_dir.join("assets/data/ca-certificates.crt");
            if ca_file.metadata().map(|m| m.len() > 0).unwrap_or(false) {
                cmd.env("SSL_CERT_FILE", &ca_file);
            }
        }
        let ssl_dirs: Vec<&str> = ["/apex/com.android.conscrypt/cacerts", "/system/etc/security/cacerts"]
            .into_iter()
            .filter(|dir| Path::new(dir).is_dir())
            .collect();
        if !ssl_dirs.is_empty() {
            cmd.env("SSL_CERT_DIR", ssl_dirs.join(":"));
        }

        let mut child = cmd
            .spawn()
            .with_context(|| format!("spawn {}", self.paths.core_bin.display()))?;
        let pid = child.id();

        if let Some(stderr) = child.stderr.take() {
            let daemon = Arc::clone(self);
            std::thread::spawn(move || {
                let reader = BufReader::new(stderr);
                for line in reader.lines().map_while(Result::ok) {
                    daemon.push_log(format!("core: {line}"));
                }
            });
        }

        let (stream, _) = tokio::time::timeout(CORE_READY_TIMEOUT, listener.accept())
            .await
            .context("timed out waiting for FlClashCore IPC connection")??;
        drop(listener);

        let (mut read_half, mut write_half) = stream.into_split();
        let (tx, mut rx) = mpsc::unbounded_channel::<Vec<u8>>();

        {
            let mut guard = self.core.lock().await;
            guard.child = Some(child);
            guard.core_pid = Some(pid);
            guard.writer = Some(tx);
            guard.connected = true;
            guard.started_at_ms = now_ms();
        }

        // Core frame writer task.
        let daemon_w = Arc::clone(self);
        tokio::spawn(async move {
            while let Some(frame) = rx.recv().await {
                if write_frame(&mut write_half, &frame).await.is_err() {
                    break;
                }
            }
            daemon_w.push_log("core socket writer closed");
        });

        // Core frame reader & demultiplexer task.
        let daemon_r = Arc::clone(self);
        tokio::spawn(async move {
            loop {
                match read_frame(&mut read_half).await {
                    Ok(frame) => daemon_r.route_core_frame(frame).await,
                    Err(err) => {
                        daemon_r.push_log(format!("core socket read ended: {err}"));
                        break;
                    }
                }
            }
            daemon_r.on_core_disconnected().await;
        });

        self.push_log(format!("FlClashCore started pid={pid}"));
        Ok(pid)
    }

    async fn route_core_frame(&self, frame: Vec<u8>) {
        if let Ok(val) = serde_json::from_slice::<serde_json::Value>(&frame) {
            if let Some(id) = val.get("id").and_then(|v| v.as_str()) {
                if !id.is_empty() {
                    if let Some(waiter) = self.pending_rpc.lock().await.remove(id) {
                        let _ = waiter.send(frame);
                        return;
                    }
                }
            }
        }
        let _ = self.event_tx.send(frame);
    }

    async fn on_core_disconnected(self: &Arc<Self>) {
        let child_to_reap = {
            let mut guard = self.core.lock().await;
            guard.connected = false;
            guard.writer = None;
            guard.core_pid = None;
            guard.child.take()
        };
        if let Some(mut c) = child_to_reap {
            let _ = c.kill();
            let _ = c.wait();
        }
        let drained: Vec<_> = self.pending_rpc.lock().await.drain().collect();
        for (id, tx) in drained {
            let err_resp = serde_json::to_vec(&MethodResponseWire {
                id: Some(id),
                result: serde_json::Value::Null,
                error: Some(serde_json::json!({
                    "code": "core_disconnected",
                    "message": "FlClashCore disconnected"
                })),
                file: None,
            })
            .unwrap_or_default();
            let _ = tx.send(err_resp);
        }

        if self.tun_active.swap(false, Ordering::AcqRel) {
            let _ = flush_all_rules();
            self.push_log("flushed Netlink rules after Core disconnect");
        }

        let should_recover = !self.shutting_down.load(Ordering::Acquire)
            && !self.intentional_stop.load(Ordering::Acquire)
            && self.state.read().await.enabled;

        if should_recover {
            let daemon = Arc::clone(self);
            tokio::spawn(async move {
                daemon.recover_core_with_backoff().await;
            });
        }
    }

    fn recover_core_with_backoff(
        self: Arc<Self>,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = ()> + Send>> {
        Box::pin(async move {
            let attempt = self.restart_count.fetch_add(1, Ordering::AcqRel) + 1;
            let backoff_secs = match attempt {
                1 => 1,
                2 => 2,
                3 => 5,
                _ => 15,
            };
            self.push_log(format!("scheduling Core recovery attempt={attempt} in {backoff_secs}s"));
            tokio::time::sleep(Duration::from_secs(backoff_secs)).await;

            if self.shutting_down.load(Ordering::Acquire)
                || self.intentional_stop.load(Ordering::Acquire)
                || !self.state.read().await.enabled
            {
                return;
            }

            if attempt > 5 {
                *self.last_error.write().await = Some("Core crash loop exceeded max retries".to_string());
                self.state.write().await.enabled = false;
                let _ = flush_all_rules();
                return;
            }

            if let Err(err) = self.restore_saved_session().await {
                self.push_log(format!("Core recovery failed: {err}"));
                *self.last_error.write().await = Some(err.to_string());
            } else {
                self.restart_count.store(0, Ordering::Release);
                *self.last_error.write().await = None;
                self.push_log("Core recovered and Native TUN restored");
            }
        })
    }

    pub async fn call_core_raw(&self, method: &str, arguments: serde_json::Value) -> Result<serde_json::Value> {
        let id = format!("rootd-{}", self.internal_seq.fetch_add(1, Ordering::Relaxed));
        let wire = MethodCallWire {
            id: Some(id.clone()),
            method: method.to_string(),
            arguments,
        };
        let bytes = serde_json::to_vec(&wire)?;
        let raw_resp = self.forward_raw_rpc_frame(&id, bytes, RPC_INTERNAL_TIMEOUT).await?;
        let resp: MethodResponseWire = serde_json::from_slice(&raw_resp)?;
        if let Some(err) = resp.error {
            bail!("core RPC {method} error: {err}");
        }
        if let Some(spill_file) = resp.file {
            let content = fs::read_to_string(&spill_file)
                .with_context(|| format!("read spill file {spill_file}"))?;
            let _ = fs::remove_file(&spill_file);
            let spilled: MethodResponseWire = serde_json::from_str(&content)?;
            return Ok(spilled.result);
        }
        Ok(resp.result)
    }

    async fn forward_raw_rpc_frame(
        &self,
        id: &str,
        frame: Vec<u8>,
        timeout: Duration,
    ) -> Result<Vec<u8>> {
        let writer = {
            let guard = self.core.lock().await;
            guard.writer.clone()
        }
        .ok_or_else(|| anyhow!("Core is not connected"))?;

        let (tx, rx) = oneshot::channel();
        self.pending_rpc.lock().await.insert(id.to_string(), tx);
        if writer.send(frame).is_err() {
            self.pending_rpc.lock().await.remove(id);
            bail!("Core writer channel closed");
        }

        match tokio::time::timeout(timeout, rx).await {
            Ok(Ok(bytes)) => Ok(bytes),
            Ok(Err(_)) => bail!("Core response channel cancelled"),
            Err(_) => {
                self.pending_rpc.lock().await.remove(id);
                bail!("Core RPC {id} timed out")
            }
        }
    }

    pub async fn restore_saved_session(self: &Arc<Self>) -> Result<()> {
        let saved = self.state.read().await.clone();
        let selected = self.selected_map.read().await.clone();
        let Some(home_dir) = saved.home_dir.clone() else {
            bail!("no saved homeDir to restore");
        };
        self.ensure_core_running().await?;
        self.call_core_raw(
            "core.init",
            serde_json::json!({
                "home-dir": home_dir,
                "version": saved.sdk_version,
            }),
        )
        .await?;

        self.sync_dns_to_core().await;

        self.call_core_raw(
            "config.setup",
            serde_json::json!({
                "selected-map": selected,
                "options": {
                    "test-url": "https://www.gstatic.com/generate_204",
                    "skip-cert-verify": false,
                    "delay-test-timeout": 5000,
                    "mitm-capture": false
                }
            }),
        )
        .await?;

        self.call_core_raw("listener.start", serde_json::Value::Null)
            .await?;
        self.refresh_topology_from_core().await;
        self.apply_tun_routes_for_state(&saved.tun).await?;
        Ok(())
    }

    pub async fn sync_dns_to_core(&self) {
        let dns_servers = read_android_dns_servers();
        let uplink = read_active_uplink_interface();
        *self.active_dns.write().await = dns_servers.clone();
        *self.active_uplink.write().await = uplink;
        let _ = self
            .call_core_raw("dns.update", serde_json::json!({ "servers": dns_servers }))
            .await;
    }

    pub async fn refresh_topology_from_core(&self) {
        if let Ok(val) = self
            .call_core_raw("proxy.topology", serde_json::Value::Null)
            .await
        {
            if let Ok(map) = serde_json::from_value::<HashMap<String, ProxyTopologyEntry>>(val) {
                self.delay_scheduler.update_topology(map).await;
            }
        }
    }

    pub async fn apply_tun_routes_for_state(&self, spec: &TunRouteSpec) -> Result<usize> {
        let pkg_map = load_package_uids(&self.paths.packages_list);
        let uids = resolve_target_uids(spec, &pkg_map);
        let installed = apply_tun_routes(spec, &uids)?;
        self.tun_active.store(true, Ordering::Release);
        self.push_log(format!(
            "applied {installed} Netlink policy rules on {} (mode={:?}, uids={}, ipv6={})",
            spec.device,
            spec.app_filter_mode,
            uids.len(),
            spec.ipv6
        ));
        Ok(installed)
    }

    pub async fn stop_tun_and_optionally_core(&self, keep_core: bool) -> Result<()> {
        let removed = flush_all_rules()?;
        self.tun_active.store(false, Ordering::Release);
        self.push_log(format!("flushed {removed} Netlink policy rules"));

        if !keep_core {
            self.intentional_stop.store(true, Ordering::Release);
            let mut st = self.state.write().await;
            st.enabled = false;
            self.save_persistent_state(&st);
            drop(st);

            let _ = self
                .call_core_raw("listener.stop", serde_json::Value::Null)
                .await;
            let mut guard = self.core.lock().await;
            guard.connected = false;
            guard.writer = None;
            guard.core_pid = None;
            if let Some(mut child) = guard.child.take() {
                #[cfg(any(target_os = "linux", target_os = "android"))]
                unsafe {
                    libc::kill(child.id() as libc::pid_t, libc::SIGTERM);
                }
                for _ in 0..30 {
                    if let Ok(Some(_)) = child.try_wait() {
                        break;
                    }
                    std::thread::sleep(Duration::from_millis(50));
                }
                let _ = child.kill();
                let _ = child.wait();
            }
        }
        Ok(())
    }

    pub async fn status(&self) -> DaemonStatus {
        let guard = self.core.lock().await;
        let core_pid = guard.core_pid;
        let core_connected = guard.connected;
        let started_at_ms = guard.started_at_ms;
        drop(guard);

        let core_open_fds = core_pid.and_then(|pid| {
            fs::read_dir(format!("/proc/{pid}/fd"))
                .ok()
                .map(|entries| entries.count())
        });
        let st = self.state.read().await.clone();
        DaemonStatus {
            daemon_pid: std::process::id(),
            core_pid,
            core_running: core_pid.is_some(),
            core_connected,
            tun_active: self.tun_active.load(Ordering::Acquire),
            tun_device: st.tun.device,
            ipv6: st.tun.ipv6,
            auto_start: st.auto_start,
            enabled: st.enabled,
            started_at_ms,
            route_rule_count: count_managed_rules().unwrap_or(0),
            active_uplink: self.active_uplink.read().await.clone(),
            active_dns: self.active_dns.read().await.clone(),
            core_open_fds,
            app_filter_mode: st.tun.app_filter_mode,
            app_filter_count: st.tun.app_packages.len() + st.tun.app_uids.len(),
            restart_count: self.restart_count.load(Ordering::Relaxed),
            last_error: self.last_error.read().await.clone(),
            delay_metrics: self.delay_scheduler.metrics(),
        }
    }

    pub async fn handle_rpc_client(self: Arc<Self>, mut stream: TcpStream, peer_addr: SocketAddr, local_addr: SocketAddr) {
        let allowed_uid = self.current_app_uid().or_else(|| self.refresh_app_uid());
        if !verify_loopback_peer(peer_addr, local_addr, allowed_uid) && !self.paths.skip_uid_check {
            self.push_log(format!("rejected unauthorized RPC TCP peer {peer_addr}"));
            return;
        }
        let handshake_raw = match tokio::time::timeout(Duration::from_secs(5), read_frame(&mut stream)).await {
            Ok(Ok(bytes)) => bytes,
            _ => return,
        };
        let Ok(handshake) = serde_json::from_slice::<RpcHandshake>(&handshake_raw) else {
            return;
        };
        if handshake.protocol_version != PROTOCOL_VERSION || !constant_time_eq(&handshake.token, &self.token) {
            self.push_log(format!("rejected invalid RPC token from {peer_addr}"));
            return;
        }

        let (mut rd, mut wr) = stream.into_split();
        let (client_tx, mut client_rx) = mpsc::unbounded_channel::<Vec<u8>>();
        let mut event_rx = self.event_tx.subscribe();

        // Client writer loop: delivers both RPC replies and broadcast Core events.
        let writer_handle = tokio::spawn(async move {
            loop {
                tokio::select! {
                    maybe_msg = client_rx.recv() => {
                        let Some(msg) = maybe_msg else { break; };
                        if write_frame(&mut wr, &msg).await.is_err() {
                            break;
                        }
                    }
                    event_res = event_rx.recv() => {
                        match event_res {
                            Ok(event_frame) => {
                                if write_frame(&mut wr, &event_frame).await.is_err() {
                                    break;
                                }
                            }
                            Err(broadcast::error::RecvError::Lagged(_)) => continue,
                            Err(broadcast::error::RecvError::Closed) => break,
                        }
                    }
                }
            }
        });

        loop {
            let Ok(frame) = read_frame(&mut rd).await else {
                break;
            };
            let daemon = Arc::clone(&self);
            let tx = client_tx.clone();
            tokio::spawn(async move {
                daemon.handle_client_rpc_frame(frame, tx).await;
            });
        }

        drop(client_tx);
        writer_handle.abort();
    }

    async fn handle_client_rpc_frame(
        self: Arc<Self>,
        frame: Vec<u8>,
        client_tx: mpsc::UnboundedSender<Vec<u8>>,
    ) {
        let Ok(call) = serde_json::from_slice::<MethodCallWire>(&frame) else {
            return;
        };
        let id = call.id.clone().unwrap_or_default();
        if call.method == "proxy.testDelay" {
            let proxy_name = call
                .arguments
                .get("proxy-name")
                .and_then(|v| v.as_str())
                .unwrap_or_default()
                .to_string();
            let test_url = call
                .arguments
                .get("test-url")
                .and_then(|v| v.as_str())
                .unwrap_or("https://www.gstatic.com/generate_204")
                .to_string();
            let timeout_ms = call
                .arguments
                .get("timeout")
                .and_then(|v| v.as_u64())
                .unwrap_or(5000);
            let force = call
                .arguments
                .get("force")
                .and_then(|v| v.as_bool())
                .unwrap_or(false);

            let daemon_exec = Arc::clone(&self);
            let req = DelayProbeRequest {
                proxy_name: proxy_name.clone(),
                test_url: test_url.clone(),
                timeout_ms,
                force,
                interactive: true,
            };
            let open_fds = self.core.lock().await.core_pid.and_then(|pid| {
                fs::read_dir(format!("/proc/{pid}/fd")).ok().map(|e| e.count())
            });
            let cancelled = AtomicBool::new(false);
            let probe = self
                .delay_scheduler
                .probe_one(req, open_fds, &cancelled, move |r| {
                    let d = daemon_exec;
                    async move {
                        match d
                            .call_core_raw(
                                "proxy.testDelay",
                                serde_json::json!({
                                    "proxy-name": r.proxy_name,
                                    "test-url": r.test_url,
                                    "timeout": r.timeout_ms,
                                    "force": r.force,
                                }),
                            )
                            .await
                        {
                            Ok(val) => val.get("value").and_then(|v| v.as_i64()).unwrap_or(-2) as i32,
                            Err(_) => -2,
                        }
                    }
                })
                .await;

            let resp = MethodResponseWire {
                id: call.id,
                result: serde_json::json!({
                    "url": probe.test_url,
                    "name": probe.proxy_name,
                    "value": probe.delay_ms,
                }),
                error: None,
                file: None,
            };
            if let Ok(bytes) = serde_json::to_vec(&resp) {
                let _ = client_tx.send(bytes);
            }
            return;
        }

        // Persist selected proxy changes so crash recovery & boot auto-start preserve user choice.
        if call.method == "proxy.select" {
            if let (Some(g), Some(p)) = (
                call.arguments.get("group-name").and_then(|v| v.as_str()),
                call.arguments.get("proxy-name").and_then(|v| v.as_str()),
            ) {
                let mut map = self.selected_map.write().await;
                map.insert(g.to_string(), p.to_string());
                self.save_selected_map(&map);
            }
        } else if call.method == "core.init" {
            if let Some(hd) = call.arguments.get("home-dir").and_then(|v| v.as_str()) {
                let mut st = self.state.write().await;
                st.home_dir = Some(hd.to_string());
                self.save_persistent_state(&st);
            }
        }

        let is_setup = call.method == "config.setup";
        match self.forward_raw_rpc_frame(&id, frame, Duration::from_secs(180)).await {
            Ok(resp_bytes) => {
                let _ = client_tx.send(resp_bytes);
                if is_setup {
                    self.refresh_topology_from_core().await;
                }
            }
            Err(err) => {
                let err_resp = MethodResponseWire {
                    id: call.id,
                    result: serde_json::Value::Null,
                    error: Some(serde_json::json!({
                        "code": "core_error",
                        "message": err.to_string(),
                    })),
                    file: None,
                };
                if let Ok(bytes) = serde_json::to_vec(&err_resp) {
                    let _ = client_tx.send(bytes);
                }
            }
        }
    }

    pub async fn run(self: Arc<Self>) -> Result<()> {
        let control_addr: SocketAddr = ([127, 0, 0, 1], self.paths.control_port).into();
        let rpc_addr: SocketAddr = ([127, 0, 0, 1], self.paths.rpc_port).into();

        // Spawn RPC bridge TCP listener.
        let rpc_listener = TcpListener::bind(rpc_addr)
            .await
            .with_context(|| format!("bind RPC port {rpc_addr}"))?;
        let daemon_rpc = Arc::clone(&self);
        tokio::spawn(async move {
            loop {
                match rpc_listener.accept().await {
                    Ok((stream, peer)) => {
                        if let Ok(local) = stream.local_addr() {
                            let d = Arc::clone(&daemon_rpc);
                            tokio::spawn(async move {
                                d.handle_rpc_client(stream, peer, local).await;
                            });
                        }
                    }
                    Err(err) => {
                        daemon_rpc.push_log(format!("RPC accept error: {err}"));
                        tokio::time::sleep(Duration::from_millis(250)).await;
                    }
                }
            }
        });

        // Spawn Netlink network-change listener (Wi-Fi <-> mobile auto recovery).
        let (net_tx, mut net_rx) = mpsc::unbounded_channel::<()>();
        spawn_netlink_watcher(net_tx).await;
        let daemon_net = Arc::clone(&self);
        tokio::spawn(async move {
            let mut last_uplink: Option<String> = None;
            while net_rx.recv().await.is_some() {
                tokio::time::sleep(Duration::from_millis(400)).await;
                while net_rx.try_recv().is_ok() {}
                if !daemon_net.tun_active.load(Ordering::Acquire) {
                    continue;
                }
                daemon_net.sync_dns_to_core().await;
                let uplink = daemon_net.active_uplink.read().await.clone();
                if uplink != last_uplink {
                    last_uplink = uplink.clone();
                    let _ = daemon_net
                        .call_core_raw("network.reset", serde_json::Value::Null)
                        .await;
                    daemon_net.delay_scheduler.invalidate_cache().await;
                    let st = daemon_net.state.read().await.clone();
                    let _ = daemon_net.apply_tun_routes_for_state(&st.tun).await;
                    daemon_net.push_log(format!("uplink switched -> {uplink:?}; refreshed DNS & Netlink routes"));
                }
            }
        });

        // Periodically check if app files dir became unlocked/available (e.g. Android FBE after boot)
        // so stale pre-reboot token files are always overwritten for the active daemon instance.
        let daemon_ipc = Arc::clone(&self);
        tokio::spawn(async move {
            let mut interval = tokio::time::interval(Duration::from_secs(2));
            loop {
                interval.tick().await;
                if daemon_ipc.shutting_down.load(Ordering::Acquire) {
                    break;
                }
                let prev_uid = daemon_ipc.current_app_uid();
                let cur_uid = daemon_ipc.refresh_app_uid();
                if !daemon_ipc.ipc_provisioned.load(Ordering::Acquire)
                    || !daemon_ipc.paths.ipc_file.exists()
                    || prev_uid != cur_uid
                {
                    daemon_ipc.write_ipc_metadata();
                }
            }
        });

        // Auto-restore saved VPN/TUN state on boot if enabled & autoStart.
        let saved = self.state.read().await.clone();
        if saved.enabled && saved.auto_start && saved.home_dir.is_some() {
            let daemon_boot = Arc::clone(&self);
            tokio::spawn(async move {
                if let Err(err) = daemon_boot.restore_saved_session().await {
                    daemon_boot.push_log(format!("boot auto-restore skipped/failed: {err}"));
                }
            });
        }

        // Start authenticated Warp HTTP control server.
        let filter = build_control_routes(Arc::clone(&self));
        let control_listener = TcpListener::bind(control_addr)
            .await
            .with_context(|| format!("bind control port {control_addr}"))?;

        let daemon_ctrl = Arc::clone(&self);
        let incoming = tokio_stream::wrappers::TcpListenerStream::new(control_listener);
        let daemon_shutdown = Arc::clone(&self);
        let shutdown = async move {
            wait_for_shutdown_signal().await;
            daemon_shutdown.shutting_down.store(true, Ordering::Release);
            let _ = daemon_shutdown.stop_tun_and_optionally_core(false).await;
        };

        let _ = daemon_ctrl;
        warp::serve(filter)
            .serve_incoming_with_graceful_shutdown(incoming, shutdown)
            .await;
        Ok(())
    }
}

#[derive(Debug)]
struct AuthRejected(&'static str);
impl warp::reject::Reject for AuthRejected {}

fn build_control_routes(
    daemon: Arc<RootDaemon>,
) -> impl Filter<Extract = (impl Reply,), Error = std::convert::Infallible> + Clone {
    let port = daemon.paths.control_port;
    let expected_token = daemon.token.clone();

    let auth_guard = warp::header::optional::<String>("origin")
        .and(warp::header::optional::<String>("host"))
        .and(warp::header::optional::<String>(TOKEN_HEADER))
        .and_then(
            move |origin: Option<String>, host: Option<String>, token: Option<String>| {
                let expected = expected_token.clone();
                async move {
                    if !is_valid_local_headers(origin.as_deref(), host.as_deref(), port) {
                        return Err(warp::reject::custom(AuthRejected("invalidOriginOrHost")));
                    }
                    let Some(provided) = token else {
                        return Err(warp::reject::custom(AuthRejected("missingToken")));
                    };
                    if !constant_time_eq(provided.trim(), &expected) {
                        return Err(warp::reject::custom(AuthRejected("invalidToken")));
                    }
                    Ok(())
                }
            },
        )
        .untuple_one();

    let d1 = Arc::clone(&daemon);
    let ping = warp::path("ping").and(warp::path::end()).and(warp::get()).then(move || {
        let d = Arc::clone(&d1);
        async move {
            let status = d.status().await;
            warp::reply::json(&serde_json::json!({
                "ok": true,
                "protocolVersion": PROTOCOL_VERSION,
                "daemonPid": status.daemon_pid,
                "coreRunning": status.core_running,
                "tunActive": status.tun_active,
            }))
        }
    });

    let d2 = Arc::clone(&daemon);
    let status = warp::path("status").and(warp::path::end()).and(warp::get()).then(move || {
        let d = Arc::clone(&d2);
        async move { warp::reply::json(&d.status().await) }
    });

    let d3 = Arc::clone(&daemon);
    let start = warp::path("start")
        .and(warp::path::end())
        .and(warp::post())
        .and(warp::body::json())
        .then(move |req: StartControlRequest| {
            let d = Arc::clone(&d3);
            async move {
                {
                    let mut st = d.state.write().await;
                    st.enabled = true;
                    if let Some(hd) = req.home_dir {
                        st.home_dir = Some(hd);
                    }
                    if let Some(cp) = req.config_path {
                        st.config_path = Some(cp);
                    }
                    if let Some(sv) = req.sdk_version {
                        st.sdk_version = sv;
                    }
                    if let Some(tun) = req.tun {
                        st.tun = tun;
                    }
                    d.save_persistent_state(&st);
                }
                match d.ensure_core_running().await {
                    Ok(pid) => {
                        if req.apply_routes.unwrap_or(false) {
                            let st = d.state.read().await.clone();
                            let _ = d.apply_tun_routes_for_state(&st.tun).await;
                        }
                        warp::reply::with_status(
                            warp::reply::json(&serde_json::json!({ "ok": true, "corePid": pid })),
                            StatusCode::OK,
                        )
                    }
                    Err(err) => warp::reply::with_status(
                        warp::reply::json(&serde_json::json!({ "ok": false, "error": err.to_string() })),
                        StatusCode::INTERNAL_SERVER_ERROR,
                    ),
                }
            }
        });

    let d4 = Arc::clone(&daemon);
    let stop = warp::path("stop")
        .and(warp::path::end())
        .and(warp::post())
        .and(warp::body::json())
        .then(move |req: StopControlRequest| {
            let d = Arc::clone(&d4);
            async move {
                match d.stop_tun_and_optionally_core(req.keep_core).await {
                    Ok(()) => warp::reply::with_status(
                        warp::reply::json(&serde_json::json!({ "ok": true })),
                        StatusCode::OK,
                    ),
                    Err(err) => warp::reply::with_status(
                        warp::reply::json(&serde_json::json!({ "ok": false, "error": err.to_string() })),
                        StatusCode::INTERNAL_SERVER_ERROR,
                    ),
                }
            }
        });

    let d5 = Arc::clone(&daemon);
    let tun_apply = warp::path!("tun" / "apply")
        .and(warp::path::end())
        .and(warp::post())
        .and(warp::body::json())
        .then(move |spec: TunRouteSpec| {
            let d = Arc::clone(&d5);
            async move {
                {
                    let mut st = d.state.write().await;
                    st.tun = spec.clone();
                    st.enabled = true;
                    d.save_persistent_state(&st);
                }
                d.sync_dns_to_core().await;
                match d.apply_tun_routes_for_state(&spec).await {
                    Ok(rules) => warp::reply::with_status(
                        warp::reply::json(&serde_json::json!({ "ok": true, "rules": rules })),
                        StatusCode::OK,
                    ),
                    Err(err) => warp::reply::with_status(
                        warp::reply::json(&serde_json::json!({ "ok": false, "error": err.to_string() })),
                        StatusCode::INTERNAL_SERVER_ERROR,
                    ),
                }
            }
        });

    let d6 = Arc::clone(&daemon);
    let tun_stop = warp::path!("tun" / "stop")
        .and(warp::path::end())
        .and(warp::post())
        .then(move || {
            let d = Arc::clone(&d6);
            async move {
                let _ = d.stop_tun_and_optionally_core(true).await;
                warp::reply::json(&serde_json::json!({ "ok": true }))
            }
        });

    let d7 = Arc::clone(&daemon);
    let recover = warp::path!("routes" / "recover")
        .and(warp::path::end())
        .and(warp::post())
        .then(move || {
            let d = Arc::clone(&d7);
            async move {
                let removed = flush_all_rules().unwrap_or(0);
                d.tun_active.store(false, Ordering::Release);
                warp::reply::json(&serde_json::json!({ "ok": true, "removedRules": removed }))
            }
        });

    let d8 = Arc::clone(&daemon);
    let sync = warp::path!("state" / "sync")
        .and(warp::path::end())
        .and(warp::post())
        .and(warp::body::json())
        .then(move |req: StateSyncRequest| {
            let d = Arc::clone(&d8);
            async move {
                {
                    let mut st = d.state.write().await;
                    if let Some(auto_start) = req.auto_start {
                        st.auto_start = auto_start;
                    }
                    if let Some(hd) = req.home_dir {
                        st.home_dir = Some(hd);
                    }
                    if let Some(cp) = req.config_path {
                        st.config_path = Some(cp);
                    }
                    if let Some(sv) = req.sdk_version {
                        st.sdk_version = sv;
                    }
                    if let Some(tun) = req.tun {
                        st.tun = tun;
                    }
                    d.save_persistent_state(&st);
                }
                if let Some(full_sel) = req.selected_map {
                    let mut map = d.selected_map.write().await;
                    *map = full_sel;
                    d.save_selected_map(&map);
                }
                if let (Some(g), Some(p)) = (req.selected_group, req.selected_proxy) {
                    let mut map = d.selected_map.write().await;
                    map.insert(g, p);
                    d.save_selected_map(&map);
                }
                warp::reply::json(&serde_json::json!({ "ok": true }))
            }
        });

    let d9 = Arc::clone(&daemon);
    let delay_metrics = warp::path!("delay" / "metrics")
        .and(warp::path::end())
        .and(warp::get())
        .then(move || {
            let d = Arc::clone(&d9);
            async move { warp::reply::json(&d.delay_scheduler.metrics()) }
        });

    let d10 = Arc::clone(&daemon);
    let delay_batch = warp::path!("delay" / "batch")
        .and(warp::path::end())
        .and(warp::post())
        .and(warp::body::json())
        .then(move |req: BatchDelayRequest| {
            let d = Arc::clone(&d10);
            async move {
                let open_fds = d.core.lock().await.core_pid.and_then(|pid| {
                    fs::read_dir(format!("/proc/{pid}/fd")).ok().map(|e| e.count())
                });
                let cancelled = Arc::new(AtomicBool::new(false));
                let daemon_exec = Arc::clone(&d);
                let exec = Arc::new(move |r: DelayProbeRequest| {
                    let dd = Arc::clone(&daemon_exec);
                    async move {
                        match dd
                            .call_core_raw(
                                "proxy.testDelay",
                                serde_json::json!({
                                    "proxy-name": r.proxy_name,
                                    "test-url": r.test_url,
                                    "timeout": r.timeout_ms,
                                    "force": r.force,
                                }),
                            )
                            .await
                        {
                            Ok(val) => val.get("value").and_then(|v| v.as_i64()).unwrap_or(-2) as i32,
                            Err(_) => -2,
                        }
                    }
                });
                let results = d
                    .delay_scheduler
                    .run_batch(req.requests, open_fds, cancelled, exec)
                    .await;
                warp::reply::json(&serde_json::json!({
                    "results": results,
                    "metrics": d.delay_scheduler.metrics(),
                }))
            }
        });

    let d11 = Arc::clone(&daemon);
    let logs = warp::path("logs")
        .and(warp::path::end())
        .and(warp::get())
        .then(move || {
            let d = Arc::clone(&d11);
            async move { d.get_logs_text() }
        });

    auth_guard
        .and(
            ping.or(status)
                .or(start)
                .or(stop)
                .or(tun_apply)
                .or(tun_stop)
                .or(recover)
                .or(sync)
                .or(delay_metrics)
                .or(delay_batch)
                .or(logs),
        )
        .recover(handle_control_rejection)
}

async fn handle_control_rejection(
    err: Rejection,
) -> std::result::Result<impl Reply, std::convert::Infallible> {
    if let Some(AuthRejected(reason)) = err.find::<AuthRejected>() {
        let code = if *reason == "invalidOriginOrHost" {
            StatusCode::FORBIDDEN
        } else {
            StatusCode::UNAUTHORIZED
        };
        return Ok(warp::reply::with_status(
            warp::reply::json(&serde_json::json!({ "ok": false, "error": *reason })),
            code,
        ));
    }
    if err.is_not_found() {
        return Ok(warp::reply::with_status(
            warp::reply::json(&serde_json::json!({ "ok": false, "error": "notFound" })),
            StatusCode::NOT_FOUND,
        ));
    }
    Ok(warp::reply::with_status(
        warp::reply::json(&serde_json::json!({ "ok": false, "error": "badRequest" })),
        StatusCode::BAD_REQUEST,
    ))
}

async fn write_frame<W: AsyncWriteExt + Unpin>(writer: &mut W, payload: &[u8]) -> Result<()> {
    if payload.len() > MAX_FRAME_SIZE {
        bail!("frame too large");
    }
    let len_bytes = (payload.len() as u32).to_le_bytes();
    writer.write_all(&len_bytes).await?;
    writer.write_all(payload).await?;
    Ok(())
}

async fn read_frame<R: AsyncReadExt + Unpin>(reader: &mut R) -> Result<Vec<u8>> {
    let mut len_buf = [0u8; 4];
    reader.read_exact(&mut len_buf).await?;
    let len = u32::from_le_bytes(len_buf) as usize;
    if len > MAX_FRAME_SIZE {
        bail!("frame exceeds limit: {len}");
    }
    let mut data = vec![0u8; len];
    reader.read_exact(&mut data).await?;
    Ok(data)
}

async fn wait_for_shutdown_signal() {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{signal, SignalKind};
        let mut sigterm = signal(SignalKind::terminate()).ok();
        let mut sigint = signal(SignalKind::interrupt()).ok();
        tokio::select! {
            _ = async { if let Some(ref mut s) = sigterm { s.recv().await; } else { std::future::pending::<()>().await; } } => {},
            _ = async { if let Some(ref mut s) = sigint { s.recv().await; } else { std::future::pending::<()>().await; } } => {},
        }
    }
    #[cfg(not(unix))]
    {
        let _ = tokio::signal::ctrl_c().await;
    }
}

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;

    struct HostTestFixture {
        tmp: PathBuf,
        home_dir: PathBuf,
        daemon: Arc<RootDaemon>,
        rpc_port: u16,
        control_task: tokio::task::JoinHandle<()>,
        rpc_task: tokio::task::JoinHandle<()>,
    }

    impl HostTestFixture {
        async fn setup(name: &str) -> Option<Self> {
            let repo_root = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
                .parent()
                .unwrap()
                .parent()
                .unwrap()
                .to_path_buf();
            let host_core = repo_root.join("dist/bin/FlClashCore-host");
            let fixture_yaml = repo_root.join("test_fixtures/homeport_plus.yaml");
            if !host_core.exists() || !fixture_yaml.exists() {
                eprintln!("skipping {name}: host core or fixture missing");
                return None;
            }

            let short = match name {
                "e2e_rootd_auth_core" => "flc_auth",
                "e2e_rootd_crash_recover" => "flc_rec",
                _ => "flc_100r",
            };
            let tmp = std::env::temp_dir().join(short);
            let _ = fs::remove_dir_all(&tmp);
            let home_dir = tmp.join("home");
            fs::create_dir_all(&home_dir).unwrap();
            let assets_dir = repo_root.join("assets/data");
            for (src_name, dst_names) in [
                ("GEOIP.metadb", &["GEOIP.metadb", "geoip.metadb", "Country.mmdb"][..]),
                ("GEOIP.dat", &["GEOIP.dat", "GeoIP.dat"][..]),
                ("GEOSITE.dat", &["GEOSITE.dat", "GeoSite.dat"][..]),
                ("ASN.mmdb", &["ASN.mmdb"][..]),
            ] {
                let src = assets_dir.join(src_name);
                if src.exists() {
                    for dst_name in dst_names {
                        let dst = home_dir.join(dst_name);
                        #[cfg(unix)]
                        let _ = std::os::unix::fs::symlink(&src, &dst);
                        #[cfg(not(unix))]
                        let _ = fs::copy(&src, &dst);
                    }
                }
            }
            let yaml_text = fs::read_to_string(&fixture_yaml).unwrap();
            let safe_yaml = yaml_text
                .replace("external-ui: ./dashboard", "external-ui: ''")
                .replace("external-controller: 127.0.0.1:9090", "external-controller: ''")
                .replace("tproxy-port: 9898", "tproxy-port: 0")
                .replace("redir-port: 9797", "redir-port: 0")
                .replace("mixed-port: 7890", "mixed-port: 0")
                .replace("listen: 127.0.0.1:1053", "listen: ''");
            fs::write(home_dir.join("config.yaml"), safe_yaml).unwrap();

            let control_listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
            let control_port = control_listener.local_addr().unwrap().port();
            let rpc_listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
            let rpc_port = rpc_listener.local_addr().unwrap().port();

            let paths = DaemonPaths {
                base_dir: tmp.join("adb_root"),
                core_bin: host_core,
                packages_list: tmp.join("packages.list"),
                ipc_file: tmp.join("app_ipc.json"),
                expected_core_sha256: String::new(),
                skip_uid_check: true,
                control_port,
                rpc_port,
            };
            let daemon = RootDaemon::new(paths).unwrap();
            let control_filter = build_control_routes(Arc::clone(&daemon));
            let incoming = tokio_stream::wrappers::TcpListenerStream::new(control_listener);
            let control_task = tokio::spawn(async move {
                warp::serve(control_filter).serve_incoming(incoming).await;
            });

            let d_rpc = Arc::clone(&daemon);
            let rpc_task = tokio::spawn(async move {
                while let Ok((stream, peer)) = rpc_listener.accept().await {
                    let local = stream.local_addr().unwrap();
                    let dd = Arc::clone(&d_rpc);
                    tokio::spawn(async move {
                        dd.handle_rpc_client(stream, peer, local).await;
                    });
                }
            });

            Some(Self {
                tmp,
                home_dir,
                daemon,
                rpc_port,
                control_task,
                rpc_task,
            })
        }

        async fn connect_rpc(&self) -> TcpStream {
            let mut stream = TcpStream::connect(("127.0.0.1", self.rpc_port)).await.unwrap();
            let handshake = serde_json::to_vec(&serde_json::json!({
                "token": self.daemon.token,
                "protocolVersion": PROTOCOL_VERSION,
            }))
            .unwrap();
            write_frame(&mut stream, &handshake).await.unwrap();
            stream
        }

        async fn rpc_call(
            &self,
            stream: &mut TcpStream,
            id: &str,
            method: &str,
            arguments: serde_json::Value,
        ) -> MethodResponseWire {
            let call = serde_json::to_vec(&MethodCallWire {
                id: Some(id.to_string()),
                method: method.to_string(),
                arguments,
            })
            .unwrap();
            write_frame(stream, &call).await.unwrap();
            loop {
                let f = read_frame(stream).await.unwrap();
                let v: MethodResponseWire = serde_json::from_slice(&f).unwrap();
                if v.id.as_deref() == Some(id) {
                    return v;
                }
            }
        }

        async fn teardown(self) {
            let _ = self.daemon.stop_tun_and_optionally_core(false).await;
            self.control_task.abort();
            self.rpc_task.abort();
            let _ = fs::remove_dir_all(&self.tmp);
        }
    }

    #[tokio::test]
    async fn end_to_end_daemon_authenticates_and_drives_real_core_with_homeport_yaml() {
        let Some(fx) = HostTestFixture::setup("e2e_rootd_auth_core").await else {
            return;
        };

        let routes = build_control_routes(Arc::clone(&fx.daemon));
        // 1. Auth boundary verification: missing/wrong token -> 401; bad Origin/Host -> 403.
        let missing = warp::test::request().method("GET").path("/status").reply(&routes).await;
        assert_eq!(missing.status(), StatusCode::UNAUTHORIZED);

        let wrong_tok = warp::test::request()
            .method("GET")
            .path("/status")
            .header(TOKEN_HEADER, "deadbeef")
            .reply(&routes)
            .await;
        assert_eq!(wrong_tok.status(), StatusCode::UNAUTHORIZED);

        let bad_origin = warp::test::request()
            .method("GET")
            .path("/status")
            .header("origin", "https://evil.example")
            .header(TOKEN_HEADER, &fx.daemon.token)
            .reply(&routes)
            .await;
        assert_eq!(bad_origin.status(), StatusCode::FORBIDDEN);

        let bad_host = warp::test::request()
            .method("GET")
            .path("/status")
            .header("host", "evil.example:47891")
            .header(TOKEN_HEADER, &fx.daemon.token)
            .reply(&routes)
            .await;
        assert_eq!(bad_host.status(), StatusCode::FORBIDDEN);

        let auth_resp = warp::test::request()
            .method("GET")
            .path("/status")
            .header(TOKEN_HEADER, &fx.daemon.token)
            .reply(&routes)
            .await;
        assert_eq!(auth_resp.status(), StatusCode::OK);

        // Invalid RPC handshake must be rejected immediately.
        let mut bad_rpc = TcpStream::connect(("127.0.0.1", fx.rpc_port)).await.unwrap();
        let bad_hs = serde_json::to_vec(&serde_json::json!({
            "token": "wrong-token",
            "protocolVersion": PROTOCOL_VERSION,
        }))
        .unwrap();
        let _ = write_frame(&mut bad_rpc, &bad_hs).await;
        assert!(read_frame(&mut bad_rpc).await.is_err());

        // 2. Boot real FlClashCore-host and verify HomePort config + dialer-proxy topology.
        let pid = fx.daemon.ensure_core_running().await.expect("start host core");
        assert!(pid > 0);

        let mut rpc = fx.connect_rpc().await;
        let init_reply = fx
            .rpc_call(
                &mut rpc,
                "1",
                "core.init",
                serde_json::json!({ "home-dir": fx.home_dir.to_string_lossy(), "version": 35 }),
            )
            .await;
        assert!(init_reply.error.is_none(), "core.init failed: {:?}", init_reply.error);

        let setup_reply = fx
            .rpc_call(
                &mut rpc,
                "2",
                "config.setup",
                serde_json::json!({
                    "selected-map": { "住宅前置控制": "SC 手动选择具体节点" },
                    "options": {
                        "test-url": "https://www.gstatic.com/generate_204",
                        "skip-cert-verify": false,
                        "delay-test-timeout": 5000,
                        "mitm-capture": false
                    }
                }),
            )
            .await;
        assert!(setup_reply.error.is_none(), "config.setup failed: {:?}", setup_reply.error);

        fx.daemon.refresh_topology_from_core().await;
        let front = fx.daemon.delay_scheduler.resolve_front_proxy("住宅链路｜手动前置").await;
        assert!(front.is_some(), "expected resolved dialer-proxy front proxy for 住宅链路｜手动前置");

        fx.teardown().await;
    }

    #[tokio::test]
    async fn ui_disconnect_persists_core_and_sigkill_auto_recovers_real_core() {
        let Some(fx) = HostTestFixture::setup("e2e_rootd_crash_recover").await else {
            return;
        };

        {
            let mut st = fx.daemon.state.write().await;
            st.enabled = true;
            st.home_dir = Some(fx.home_dir.to_string_lossy().to_string());
            st.sdk_version = 37;
        }
        *fx.daemon.selected_map.write().await = HashMap::from([(
            "住宅前置控制".to_string(),
            "SC 手动选择具体节点".to_string(),
        )]);

        let old_pid = fx.daemon.ensure_core_running().await.expect("start host core");
        let mut rpc = fx.connect_rpc().await;
        let _ = fx
            .rpc_call(
                &mut rpc,
                "1",
                "core.init",
                serde_json::json!({ "home-dir": fx.home_dir.to_string_lossy(), "version": 37 }),
            )
            .await;
        let _ = fx
            .rpc_call(
                &mut rpc,
                "2",
                "config.setup",
                serde_json::json!({
                    "selected-map": { "住宅前置控制": "SC 手动选择具体节点" },
                    "options": {
                        "test-url": "https://www.gstatic.com/generate_204",
                        "skip-cert-verify": false,
                        "delay-test-timeout": 5000,
                        "mitm-capture": false
                    }
                }),
            )
            .await;
        let _ = fx.rpc_call(&mut rpc, "3", "listener.start", serde_json::Value::Null).await;

        // Simulate UI force-stop: drop RPC client completely, verify Core stays up & reconnectable.
        drop(rpc);
        tokio::time::sleep(Duration::from_millis(200)).await;
        let st_after_drop = fx.daemon.status().await;
        assert!(st_after_drop.core_running);
        assert_eq!(st_after_drop.core_pid, Some(old_pid));

        let mut rpc2 = fx.connect_rpc().await;
        let diag = fx.rpc_call(&mut rpc2, "4", "core.diagnostics", serde_json::Value::Null).await;
        assert!(diag.error.is_none());
        drop(rpc2);

        // Simulate Core crash via SIGKILL and verify automatic daemon recovery + selected_map restoration.
        let status = Command::new("kill")
            .args(["-9", &old_pid.to_string()])
            .status()
            .expect("invoke kill -9");
        assert!(status.success());

        let mut recovered_pid = None;
        for _ in 0..40 {
            tokio::time::sleep(Duration::from_millis(200)).await;
            let st = fx.daemon.status().await;
            if st.core_running && st.core_connected {
                if let Some(pid) = st.core_pid {
                    if pid != old_pid {
                        recovered_pid = Some(pid);
                        break;
                    }
                }
            }
        }
        let new_pid = recovered_pid.expect("FlClashCore should auto-recover with a new PID after SIGKILL");
        assert_ne!(new_pid, old_pid);

        let mut rpc3 = fx.connect_rpc().await;
        let diag_after = fx.rpc_call(&mut rpc3, "5", "core.diagnostics", serde_json::Value::Null).await;
        assert!(diag_after.error.is_none(), "post-recovery diagnostics failed: {:?}", diag_after.error);
        let front = fx.daemon.delay_scheduler.resolve_front_proxy("住宅链路｜手动前置").await;
        assert!(front.is_some(), "expected restored topology after crash recovery");

        fx.teardown().await;
    }

    #[tokio::test]
    async fn real_core_100_rounds_delay_stress_has_no_fd_or_goroutine_leak() {
        let Some(fx) = HostTestFixture::setup("e2e_rootd_100_rounds").await else {
            return;
        };

        let _pid = fx.daemon.ensure_core_running().await.expect("start host core");
        let mut rpc = fx.connect_rpc().await;
        let _ = fx
            .rpc_call(
                &mut rpc,
                "1",
                "core.init",
                serde_json::json!({ "home-dir": fx.home_dir.to_string_lossy(), "version": 37 }),
            )
            .await;
        let _ = fx
            .rpc_call(
                &mut rpc,
                "2",
                "config.setup",
                serde_json::json!({
                    "selected-map": {},
                    "options": {
                        "test-url": "http://127.0.0.1:1/generate_204",
                        "skip-cert-verify": true,
                        "delay-test-timeout": 800,
                        "mitm-capture": false
                    }
                }),
            )
            .await;
        fx.daemon.refresh_topology_from_core().await;

        let before = fx.rpc_call(&mut rpc, "3", "core.diagnostics", serde_json::Value::Null).await;
        let before_fds = before.result["open-fds"].as_i64().unwrap_or(0);
        let before_goroutines = before.result["goroutines"].as_i64().unwrap_or(0);

        let batch = vec![
            DelayProbeRequest {
                proxy_name: "DIRECT".to_string(),
                test_url: "http://127.0.0.1:1/generate_204".to_string(),
                timeout_ms: 800,
                force: false,
                interactive: false,
            },
            DelayProbeRequest {
                proxy_name: "住宅链路｜手动前置".to_string(),
                test_url: "http://127.0.0.1:1/generate_204".to_string(),
                timeout_ms: 800,
                force: false,
                interactive: false,
            },
        ];

        let cancelled = Arc::new(AtomicBool::new(false));
        for _round in 0..100 {
            let d = Arc::clone(&fx.daemon);
            let exec = Arc::new(move |req: DelayProbeRequest| {
                let dd = Arc::clone(&d);
                async move {
                    let args = serde_json::json!({
                        "proxy-name": req.proxy_name,
                        "test-url": req.test_url,
                        "timeout": req.timeout_ms as i64,
                    });
                    match tokio::time::timeout(
                        Duration::from_millis(req.timeout_ms + 1000),
                        dd.call_core_raw("proxy.delay", args),
                    )
                    .await
                    {
                        Ok(Ok(val)) => val.get("value").and_then(|v| v.as_i64()).unwrap_or(-2) as i32,
                        _ => -2,
                    }
                }
            });
            let _ = fx
                .daemon
                .delay_scheduler
                .run_batch(batch.clone(), None, Arc::clone(&cancelled), exec)
                .await;
        }

        let after = fx.rpc_call(&mut rpc, "4", "core.diagnostics", serde_json::Value::Null).await;
        let after_fds = after.result["open-fds"].as_i64().unwrap_or(0);
        let after_goroutines = after.result["goroutines"].as_i64().unwrap_or(0);
        let inflight = after.result["delay-inflight"].as_i64().unwrap_or(-1);

        assert_eq!(inflight, 0);
        assert!(
            after_fds <= before_fds + 15,
            "FD leak suspected: before={before_fds}, after={after_fds}"
        );
        assert!(
            after_goroutines <= before_goroutines + 40,
            "Goroutine leak suspected: before={before_goroutines}, after={after_goroutines}"
        );

        fx.teardown().await;
    }
}
