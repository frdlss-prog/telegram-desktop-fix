use crate::protocol::{packet_length, Tunnel};
use bytes::BytesMut;
use ctr::cipher::StreamCipher;
use futures_util::{FutureExt, SinkExt, StreamExt};
use std::{
    cmp::Reverse,
    collections::{HashMap, HashSet, VecDeque},
    io::{self, Write},
    net::{IpAddr, Ipv4Addr, SocketAddr},
    os::windows::io::AsRawSocket,
    path::{Path, PathBuf},
    sync::{
        atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering},
        Arc, Mutex, OnceLock,
    },
    time::Duration,
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    sync::{watch, Semaphore},
    task::JoinSet,
    time::{interval, timeout, timeout_at},
};
use tokio_tungstenite::{
    client_async_tls_with_config, client_async_with_config,
    tungstenite::{
        client::IntoClientRequest, http::HeaderValue, protocol::WebSocketConfig, Message,
    },
    MaybeTlsStream, WebSocketStream,
};

const CONNECT: Duration = Duration::from_secs(8);
const TCP_CONNECT: Duration = Duration::from_secs(4);
const CF_BASES: [&str; 8] = [
    "pclead.co.uk",
    "offshor.co.uk",
    "cakeisalie.co.uk",
    "noskomnadzor.co.uk",
    "lovetrue.co.uk",
    "sorokdva.co.uk",
    "pyatdesyatdva.co.uk",
    "kartoshka.co.uk",
];
const IO: Duration = Duration::from_secs(30);
type Socket = WebSocketStream<MaybeTlsStream<TcpStream>>;
type Result<T> = std::result::Result<T, String>;
#[derive(Clone, Debug, Eq, PartialEq, Hash)]
struct Route {
    host: String,
    ip: Option<Ipv4Addr>,
    sni: String,
}
impl Route {
    fn new(host: impl Into<String>, ip: Option<Ipv4Addr>) -> Self {
        let host = host.into();
        Self {
            sni: host.clone(),
            host,
            ip,
        }
    }
    fn fronted(host: impl Into<String>, ip: Option<Ipv4Addr>, sni: impl Into<String>) -> Self {
        Self {
            host: host.into(),
            ip,
            sni: sni.into(),
        }
    }
    fn label(&self) -> String {
        let mut label = self.host.clone();
        if self.sni != self.host {
            label.push_str(&format!(" SNI {}", self.sni));
        }
        if let Some(ip) = self.ip {
            label.push_str(&format!(" через {ip}"));
        } else {
            label.push_str(" через DNS");
        }
        label
    }
}

fn encode_route_store(
    preferred: &HashMap<i16, Route>,
    fronts: &[Ipv4Addr],
    ports: &HashMap<String, u16>,
) -> String {
    let mut lines = vec!["v1".to_owned()];
    let mut dcs: Vec<_> = preferred.keys().copied().collect();
    dcs.sort_unstable();
    for dc in dcs {
        let route = &preferred[&dc];
        let ip = route
            .ip
            .map(|value| value.to_string())
            .unwrap_or_else(|| "-".into());
        lines.push(format!("dc {dc} {} {ip} {}", route.host, route.sni));
    }
    for ip in fronts {
        lines.push(format!("front {ip}"));
    }
    let mut hosts: Vec<_> = ports.keys().cloned().collect();
    hosts.sort();
    for host in hosts {
        lines.push(format!("cfport {host} {}", ports[&host]));
    }
    lines.push(String::new());
    lines.join("\n")
}

fn parse_route_store(text: &str) -> (HashMap<i16, Route>, Vec<Ipv4Addr>, HashMap<String, u16>) {
    let mut preferred = HashMap::new();
    let mut fronts = Vec::new();
    let mut ports = HashMap::new();
    for line in text.lines() {
        let line = line.trim();
        if line.is_empty() || line == "v1" || line.starts_with('#') {
            continue;
        }
        let mut parts = line.split_whitespace();
        match parts.next() {
            Some("dc") => {
                let (Some(dc), Some(host), Some(ip), Some(sni), None) = (
                    parts.next().and_then(|value| value.parse().ok()),
                    parts.next(),
                    parts.next(),
                    parts.next(),
                    parts.next(),
                ) else {
                    continue;
                };
                let ip = if ip == "-" {
                    None
                } else {
                    match ip.parse() {
                        Ok(value) => Some(value),
                        Err(_) => continue,
                    }
                };
                preferred.insert(dc, Route::fronted(host, ip, sni));
            }
            Some("front") => {
                if let Some(Ok(ip)) = parts.next().map(str::parse) {
                    if !fronts.contains(&ip) {
                        fronts.push(ip);
                    }
                }
            }
            Some("cfport") => {
                if let (Some(host), Some(Ok(port))) =
                    (parts.next(), parts.next().map(str::parse::<u16>))
                {
                    if port == 80 || port == 443 {
                        ports.insert(host.to_owned(), port);
                    }
                }
            }
            _ => {}
        }
    }
    (preferred, fronts, ports)
}

fn write_route_store(
    path: &Path,
    preferred: &HashMap<i16, Route>,
    fronts: &[Ipv4Addr],
    ports: &HashMap<String, u16>,
) -> io::Result<()> {
    let parent = path.parent().unwrap_or_else(|| Path::new("."));
    std::fs::create_dir_all(parent)?;
    let mut temporary = tempfile::NamedTempFile::new_in(parent)?;
    temporary.write_all(encode_route_store(preferred, fronts, ports).as_bytes())?;
    temporary.persist(path)?;
    Ok(())
}
const WARM_AGE: Duration = Duration::from_secs(90);
const WARM_REFRESH: Duration = Duration::from_secs(60);
const WARM_ACTIVITY: Duration = Duration::from_secs(120);
const UPLOAD_SAMPLE: Duration = Duration::from_secs(2);
const UPLOAD_MIN_BYTES: u64 = 128 * 1024;
const UPLOAD_EVIDENCE_SAMPLES: usize = 3;
const UPLOAD_HISTORY_LIMIT: usize = 5;
const UPLOAD_SWITCH_COOLDOWN: Duration = Duration::from_secs(120);
const UPLOAD_MIN_GAIN_BPS: u64 = 2_000_000;
const ROUTE_SETTLE: Duration = Duration::from_millis(1000);
const SAVED_ROUTE_HEDGE: Duration = Duration::from_millis(850);
const FAST_ROUTE_RTT_US: u32 = 80_000;

type TcpInfo = windows_sys::Win32::Networking::WinSock::TCP_INFO_v0;

fn configure_upstream(tcp: &TcpStream) {
    // Leave SO_SNDBUF/SO_RCVBUF untouched. On Windows a manual buffer size
    // disables TCP autotuning and caps throughput when RTT is not tiny.
    let _ = tcp.set_nodelay(true);
}

fn ws_config() -> WebSocketConfig {
    WebSocketConfig::default()
        .read_buffer_size(256 * 1024)
        .write_buffer_size(512 * 1024)
}

fn tcp_info(socket: usize) -> Option<TcpInfo> {
    use windows_sys::Win32::Networking::WinSock::{WSAIoctl, SIO_TCP_INFO};
    let version = 0u32;
    let mut info: TcpInfo = unsafe { std::mem::zeroed() };
    let mut written = 0;
    let result = unsafe {
        WSAIoctl(
            socket,
            SIO_TCP_INFO,
            (&version as *const u32).cast(),
            4,
            (&mut info as *mut TcpInfo).cast(),
            std::mem::size_of::<TcpInfo>() as u32,
            &mut written,
            std::ptr::null_mut(),
            None,
        )
    };
    (result == 0 && written as usize >= std::mem::size_of::<TcpInfo>()).then_some(info)
}

fn socket_rtt_us(ws: &Socket) -> u32 {
    tcp_info(ws.get_ref().get_ref().as_raw_socket() as usize)
        .and_then(|info| [info.RttUs, info.MinRttUs].into_iter().find(|rtt| *rtt > 0))
        .unwrap_or(500_000)
}

fn route_rank(route: &Route, rtt_us: u32) -> (u32, u8) {
    (rtt_us, u8::from(is_cf_host(&route.host)))
}

fn direct_telegram(route: &Route) -> bool {
    route.host.ends_with(".web.telegram.org")
}

struct UploadSample {
    updated: tokio::time::Instant,
    rate_bps: u64,
    saturated: bool,
    active_connections: usize,
}

#[derive(Default)]
struct UploadHistory {
    samples: VecDeque<UploadSample>,
}

impl UploadHistory {
    fn add(&mut self, sample: UploadSample) {
        self.samples
            .retain(|sample| sample.updated.elapsed() < WARM_ACTIVITY);
        // Parallel sessions can report the same interval. Count only separate observations.
        if self.samples.back().is_some_and(|last| {
            sample.updated.saturating_duration_since(last.updated) < UPLOAD_SAMPLE
        }) {
            return;
        }
        self.samples.push_back(sample);
        while self.samples.len() > UPLOAD_HISTORY_LIMIT {
            self.samples.pop_front();
        }
    }

    fn bounds(
        &self,
        saturated_only: bool,
        active_connections: Option<usize>,
    ) -> Option<(u64, u64)> {
        let mut rates: Vec<_> = self
            .samples
            .iter()
            .filter(|sample| {
                sample.updated.elapsed() < WARM_ACTIVITY
                    && (!saturated_only || sample.saturated)
                    && active_connections.is_none_or(|count| sample.active_connections == count)
            })
            .map(|sample| sample.rate_bps)
            .collect();
        if rates.len() < UPLOAD_EVIDENCE_SAMPLES {
            return None;
        }
        rates.sort_unstable();
        let last = rates.len() - 1;
        // Compare a conservative lower quartile for the candidate with the
        // upper quartile of the current route; tolerate variation in transfer rate.
        Some((rates[last / 4], rates[(last * 3).div_ceil(4)]))
    }
}

struct WarmSocket {
    route: Route,
    socket: Socket,
    created: tokio::time::Instant,
}

#[derive(Clone, Copy, Debug)]
pub enum Level {
    Info,
    Success,
    Warning,
}
#[derive(Clone, Debug)]
pub struct LogEntry {
    pub timestamp: String,
    pub message: String,
    pub level: Level,
}

#[derive(Default)]
pub struct Stats {
    pub active: AtomicUsize,
    pub total: AtomicU64,
    pub client_handshakes: AtomicU64,
    pub bytes: AtomicU64,
    pub uploaded: AtomicU64,
    pub errors: AtomicU64,
    pub logs: Mutex<std::collections::VecDeque<LogEntry>>,
    log_limits: Mutex<std::collections::HashMap<String, (tokio::time::Instant, u64)>>,
    preferred: Mutex<HashMap<i16, Route>>,
    last_success: Mutex<HashMap<i16, tokio::time::Instant>>,
    warm: Mutex<HashMap<i16, VecDeque<WarmSocket>>>,
    upload_quality: Mutex<HashMap<(i16, Route), UploadHistory>>,
    upload_switch_at: Mutex<HashMap<i16, tokio::time::Instant>>,
    recent_upload: Mutex<HashMap<i16, tokio::time::Instant>>,
    handshake_limit: OnceLock<Arc<Semaphore>>,
    routes: Mutex<std::collections::HashMap<Route, (u32, tokio::time::Instant)>>,
    working_fronts: Mutex<Vec<Ipv4Addr>>,
    confirmed: Mutex<HashSet<i16>>,
    store: Mutex<Option<PathBuf>>,
    persisted_cf_ports: Mutex<HashMap<String, u16>>,
    pub probing: AtomicBool,
}

fn cf_ports() -> &'static Mutex<HashMap<String, u16>> {
    static PORTS: OnceLock<Mutex<HashMap<String, u16>>> = OnceLock::new();
    PORTS.get_or_init(|| Mutex::new(HashMap::new()))
}

fn cf_port_order(cached: Option<u16>) -> [u16; 2] {
    if cached == Some(80) {
        [80, 443]
    } else {
        [443, 80]
    }
}

fn remember_cf_port(host: &str, port: u16) {
    cf_ports().lock().unwrap().insert(host.to_owned(), port);
}
impl Stats {
    pub fn log(&self, message: impl Into<String>) {
        self.write_log(Level::Info, message.into());
    }
    pub fn warning(&self, message: impl Into<String>) {
        self.write_log(Level::Warning, message.into());
    }
    fn candidate_failure(&self, dc: i16, error: &str) {
        // A failed probe is expected while other candidates can still connect.
        self.limited_log(
            format!("route-candidate:{dc}"),
            Level::Info,
            format!("{} · пробный маршрут отклонён · {error}", dc_label(dc)),
        );
    }

    fn write_log(&self, level: Level, message: String) {
        let mut time: windows_sys::Win32::Foundation::SYSTEMTIME = unsafe { std::mem::zeroed() };
        unsafe {
            windows_sys::Win32::System::SystemInformation::GetLocalTime(&mut time);
        }
        let timestamp = format!("{:02}:{:02}:{:02}", time.wHour, time.wMinute, time.wSecond);
        if let Ok(mut logs) = self.logs.lock() {
            if logs.len() >= 400 {
                logs.pop_front();
            }
            logs.push_back(LogEntry {
                timestamp,
                message,
                level,
            });
        }
    }
    // An actual upstream failure is penalized. Ordinary client disconnects never
    // remove a route that has successfully delivered Telegram traffic.
    fn route_failed(&self, dc: i16, route: &Route) {
        let mut preferred = self.preferred.lock().unwrap();
        let dropped = preferred.get(&dc) == Some(route);
        if dropped {
            preferred.remove(&dc);
        }
        drop(preferred);
        if dropped {
            self.confirmed.lock().unwrap().remove(&dc);
            self.upload_switch_at.lock().unwrap().remove(&dc);
            self.persist_routes();
        }
        self.upload_quality
            .lock()
            .unwrap()
            .remove(&(dc, route.clone()));
        let mut warm = self.warm.lock().unwrap();
        if let Some(bucket) = warm.get_mut(&dc) {
            bucket.retain(|entry| &entry.route != route);
        }
        drop(warm);
        let mut routes = self.routes.lock().unwrap();
        let failures = routes
            .get(route)
            .map_or(1, |(count, _)| count.saturating_add(1));
        let delay = Duration::from_secs(15 * (1u64 << failures.saturating_sub(1).min(3)));
        routes.insert(
            route.clone(),
            (failures, tokio::time::Instant::now() + delay),
        );
    }

    fn remember_front(&self, ip: Ipv4Addr) {
        let mut fronts = self.working_fronts.lock().unwrap();
        if !fronts.contains(&ip) {
            fronts.push(ip);
            drop(fronts);
            self.persist_routes();
        }
    }

    fn known_fronts(&self) -> Vec<Ipv4Addr> {
        self.working_fronts.lock().unwrap().clone()
    }

    fn route_succeeded(&self, dc: i16, route: &Route) {
        if route.host.ends_with(".web.telegram.org") {
            if let Some(ip) = route.ip {
                self.remember_front(ip);
            }
        }
        let confirmed = self.confirmed.lock().unwrap().contains(&dc);
        let mut preferred = self.preferred.lock().unwrap();
        let keep_saved = confirmed && preferred.get(&dc).is_some_and(|saved| saved != route);
        let changed = if keep_saved {
            false
        } else {
            preferred.insert(dc, route.clone()) != Some(route.clone())
        };
        drop(preferred);
        self.confirmed.lock().unwrap().insert(dc);
        self.last_success
            .lock()
            .unwrap()
            .insert(dc, tokio::time::Instant::now());
        self.routes.lock().unwrap().remove(route);
        let current_port = cf_ports().lock().unwrap().get(&route.host).copied();
        let port_changed = current_port.is_some()
            && self
                .persisted_cf_ports
                .lock()
                .unwrap()
                .get(&route.host)
                .copied()
                != current_port;
        if changed || !confirmed || port_changed {
            self.persist_routes();
        }
    }

    fn preferred_route(&self, dc: i16) -> Option<Route> {
        let preferred = self.preferred.lock().unwrap();
        if let Some(route) = preferred.get(&dc) {
            return Some(route.clone());
        }
        if dc < 0 {
            return preferred.get(&-dc).cloned();
        }
        None
    }

    fn confirmed_route(&self, dc: i16, route: &Route) -> bool {
        self.confirmed.lock().unwrap().contains(&dc)
            && self.preferred.lock().unwrap().get(&dc) == Some(route)
    }

    fn keep_warm(&self, dc: i16, route: Route, socket: Socket) {
        self.last_success
            .lock()
            .unwrap()
            .insert(dc, tokio::time::Instant::now());
        let target = self.warm_target(dc);
        let mut warm = self.warm.lock().unwrap();
        let bucket = warm.entry(dc).or_default();
        bucket.push_back(WarmSocket {
            route,
            socket,
            created: tokio::time::Instant::now(),
        });
        while bucket.len() > target {
            bucket.pop_front();
        }
    }

    fn load_routes(&self, path: PathBuf) {
        *self.store.lock().unwrap() = Some(path.clone());
        let Ok(text) = std::fs::read_to_string(&path) else {
            return;
        };
        let (preferred, fronts, ports) = parse_route_store(&text);
        *self.persisted_cf_ports.lock().unwrap() = ports.clone();
        *cf_ports().lock().unwrap() = ports;
        if preferred.is_empty() && fronts.is_empty() {
            return;
        }
        *self.confirmed.lock().unwrap() = preferred.keys().copied().collect();
        *self.preferred.lock().unwrap() = preferred;
        *self.working_fronts.lock().unwrap() = fronts;
    }

    fn persist_routes(&self) {
        let store = self.store.lock().unwrap();
        let Some(path) = store.as_ref() else {
            return;
        };
        let preferred = self.preferred.lock().unwrap().clone();
        let fronts = self.working_fronts.lock().unwrap().clone();
        let ports = cf_ports().lock().unwrap().clone();
        if let Err(error) = write_route_store(path, &preferred, &fronts, &ports) {
            self.limited_log(
                "route-store".into(),
                Level::Warning,
                format!("Не удалось сохранить рабочие маршруты: {error}"),
            );
        } else {
            *self.persisted_cf_ports.lock().unwrap() = ports;
        }
    }

    fn saved_route_count(&self) -> usize {
        self.preferred.lock().unwrap().len()
    }

    pub fn clear_saved_routes(&self, path: &Path) -> io::Result<()> {
        self.preferred.lock().unwrap().clear();
        self.confirmed.lock().unwrap().clear();
        self.working_fronts.lock().unwrap().clear();
        self.warm.lock().unwrap().clear();
        self.upload_quality.lock().unwrap().clear();
        self.upload_switch_at.lock().unwrap().clear();
        self.recent_upload.lock().unwrap().clear();
        self.routes.lock().unwrap().clear();
        self.last_success.lock().unwrap().clear();
        cf_ports().lock().unwrap().clear();
        self.persisted_cf_ports.lock().unwrap().clear();
        *self.store.lock().unwrap() = Some(path.to_path_buf());
        match std::fs::remove_file(path) {
            Ok(()) => Ok(()),
            Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(()),
            Err(error) => Err(error),
        }
    }

    fn known_cf_base(&self) -> Option<String> {
        self.preferred.lock().unwrap().values().find_map(|route| {
            route
                .host
                .strip_prefix("kws")
                .and_then(|rest| rest.split_once('.'))
                .map(|(_, base)| base.to_owned())
                .filter(|base| is_cf_host(&format!("kws1.{base}")))
        })
    }

    fn upload_priority(&self, dc: i16, route: &Route) -> (u8, Reverse<u64>) {
        self.upload_quality
            .lock()
            .unwrap()
            .get(&(dc, route.clone()))
            .and_then(|history| history.bounds(false, None))
            .map_or((1, Reverse(0)), |(lower, _)| (0, Reverse(lower)))
    }

    fn record_upload_sample(&self, dc: i16, route: &Route, sample: UploadSample) {
        let current = self.preferred.lock().unwrap().get(&dc).cloned();
        let active_connections = Some(sample.active_connections);
        let mut quality = self.upload_quality.lock().unwrap();
        quality.entry((dc, route.clone())).or_default().add(sample);
        let Some(current) = current else {
            return;
        };
        // Only a genuinely busy current connection can establish a throughput
        // limit. Telegram may otherwise be pacing reads or uploads itself.
        let Some((_, current_upper)) = quality
            .get(&(dc, current.clone()))
            .and_then(|history| history.bounds(true, active_connections))
        else {
            return;
        };
        let better = quality
            .iter()
            .filter(|((candidate_dc, candidate), _)| *candidate_dc == dc && *candidate != current)
            .filter_map(|((_, candidate), history)| {
                history
                    .bounds(false, active_connections)
                    .map(|(lower, _)| (candidate.clone(), lower))
            })
            .filter(|(_, lower)| {
                *lower >= current_upper.saturating_add(UPLOAD_MIN_GAIN_BPS)
                    && *lower >= current_upper.saturating_mul(125) / 100
            })
            .max_by_key(|(_, lower)| *lower);
        drop(quality);
        let Some((candidate, candidate_lower)) = better else {
            return;
        };
        if self
            .routes
            .lock()
            .unwrap()
            .get(&candidate)
            .is_some_and(|(_, until)| *until > tokio::time::Instant::now())
        {
            return;
        }
        if !self.confirmed.lock().unwrap().contains(&dc) {
            return;
        }
        let mut switched = self.upload_switch_at.lock().unwrap();
        if switched
            .get(&dc)
            .is_some_and(|last| last.elapsed() < UPLOAD_SWITCH_COOLDOWN)
        {
            return;
        }
        let mut preferred = self.preferred.lock().unwrap();
        if preferred.get(&dc) != Some(&current) {
            return;
        }
        preferred.insert(dc, candidate.clone());
        switched.insert(dc, tokio::time::Instant::now());
        drop(preferred);
        drop(switched);
        // Existing encrypted sessions are unaffected. New connections will use
        // the route whose measured transfer rate is consistently higher.
        self.warm.lock().unwrap().remove(&dc);
        self.persist_routes();
        self.limited_log(
            format!("upload-switch:{dc}"),
            Level::Success,
            format!(
                "{} · подтверждён более быстрый маршрут · {:.1} → {:.1} Мбит/с · {}",
                dc_label(dc),
                current_upper as f64 / 1e6,
                candidate_lower as f64 / 1e6,
                candidate.label()
            ),
        );
    }

    fn warm_target(&self, dc: i16) -> usize {
        if dc < 0
            || self
                .recent_upload
                .lock()
                .unwrap()
                .get(&dc)
                .is_some_and(|last| last.elapsed() < WARM_ACTIVITY)
        {
            2
        } else {
            1
        }
    }

    fn observe_upload(
        &self,
        dc: i16,
        route: &Route,
        previous: &TcpInfo,
        current: &TcpInfo,
        elapsed: Duration,
    ) {
        let sent = current.BytesOut.saturating_sub(previous.BytesOut);
        if sent < UPLOAD_MIN_BYTES || elapsed < UPLOAD_SAMPLE || elapsed > Duration::from_secs(8) {
            return;
        }
        let retrans = u64::from(current.BytesRetrans.wrapping_sub(previous.BytesRetrans));
        let window = current.Cwnd.min(current.SndWnd);
        let acknowledged = current
            .BytesOut
            .saturating_sub(current.BytesInFlight as u64)
            .saturating_sub(
                previous
                    .BytesOut
                    .saturating_sub(previous.BytesInFlight as u64),
            );
        let rate_bps =
            (acknowledged.saturating_sub(retrans) as f64 * 8.0 / elapsed.as_secs_f64()) as u64;
        let rtt = current.RttUs as f64 / 1000.0;
        let loss = retrans.saturating_mul(1000) as f64 / sent as f64 / 10.0;
        if acknowledged.saturating_sub(retrans) >= UPLOAD_MIN_BYTES {
            self.record_upload_sample(
                dc,
                route,
                UploadSample {
                    updated: tokio::time::Instant::now(),
                    rate_bps,
                    saturated: window > 0 && current.BytesInFlight as u64 * 5 >= window as u64 * 4,
                    active_connections: self.active.load(Ordering::Relaxed),
                },
            );
        }
        self.recent_upload
            .lock()
            .unwrap()
            .insert(dc, tokio::time::Instant::now());
        self.last_success
            .lock()
            .unwrap()
            .insert(dc, tokio::time::Instant::now());
        self.limited_log(
            format!("upload:{dc}"),
            Level::Info,
            format!(
                "DC{} · TCP-отправка {:.1} Мбит/с · RTT {:.0}/{:.0} мс · окно {}/{} КБ · в полёте {} КБ · повторы {:.1}% · {}",
                dc.unsigned_abs(),
                rate_bps as f64 / 1e6,
                rtt,
                current.MinRttUs as f64 / 1000.0,
                current.Cwnd / 1024,
                current.SndWnd / 1024,
                current.BytesInFlight / 1024,
                loss,
                route.label()
            ),
        );
    }

    fn limited_log(&self, key: String, level: Level, message: String) {
        let now = tokio::time::Instant::now();
        let suppressed = {
            let mut limits = self.log_limits.lock().unwrap();
            match limits.get_mut(&key) {
                Some((last, count)) if now.duration_since(*last) < Duration::from_secs(30) => {
                    *count += 1;
                    return;
                }
                Some((last, count)) => {
                    *last = now;
                    std::mem::take(count)
                }
                None => {
                    limits.insert(key, (now, 0));
                    0
                }
            }
        };
        let message = if suppressed > 0 {
            format!("{message} (повторов за интервал: {suppressed})")
        } else {
            message
        };
        self.write_log(level, message);
    }
}
struct Active(Arc<Stats>);
impl Drop for Active {
    fn drop(&mut self) {
        self.0.active.fetch_sub(1, Ordering::Relaxed);
    }
}
fn dc_ip(dc: u16) -> Ipv4Addr {
    match dc {
        1 => Ipv4Addr::new(149, 154, 175, 50),
        2 => Ipv4Addr::new(149, 154, 167, 51),
        3 => Ipv4Addr::new(149, 154, 175, 100),
        4 => Ipv4Addr::new(149, 154, 167, 91),
        5 => Ipv4Addr::new(149, 154, 171, 5),
        _ => Ipv4Addr::new(91, 105, 192, 100),
    }
}
fn dc_front(dc: u16) -> Ipv4Addr {
    match dc {
        1 | 3 => Ipv4Addr::new(149, 154, 174, 100),
        5 => Ipv4Addr::new(149, 154, 170, 100),
        _ => Ipv4Addr::new(149, 154, 167, 99),
    }
}
fn shared_front(dc: u16) -> bool {
    matches!(dc, 2 | 4 | 203)
}
fn cross_fronts() -> [Ipv4Addr; 3] {
    [
        Ipv4Addr::new(149, 154, 170, 100),
        Ipv4Addr::new(149, 154, 170, 96),
        Ipv4Addr::new(149, 154, 174, 100),
    ]
}
fn ws_domains(dc: i16) -> Vec<String> {
    let id = dc.unsigned_abs();
    let domain_id = if id == 203 { 2 } else { id };
    let primary = format!("kws{domain_id}.web.telegram.org");
    let media = format!("kws{domain_id}-1.web.telegram.org");
    if dc < 0 {
        vec![media, primary]
    } else {
        vec![primary, media]
    }
}
fn push_route(candidates: &mut Vec<Route>, domain: &str, ip: Option<Ipv4Addr>) {
    let route = Route::new(domain, ip);
    if !candidates.contains(&route) {
        candidates.push(route);
    }
}
fn push_fronted(candidates: &mut Vec<Route>, host: &str, ip: Option<Ipv4Addr>, sni: &str) {
    let route = Route::fronted(host, ip, sni);
    if !candidates.contains(&route) {
        candidates.push(route);
    }
}
fn fronting_sni() -> &'static str {
    "kws5.web.telegram.org"
}
fn cf_host(dc: i16, base: &str) -> String {
    let id = dc.unsigned_abs();
    let domain_id = if id == 203 { 2 } else { id };
    format!("kws{domain_id}.{base}")
}
fn is_cf_host(host: &str) -> bool {
    host.ends_with(".co.uk")
}
async fn resolve_addrs(domain: &str) -> Result<Vec<SocketAddr>> {
    resolve_addrs_port(domain, 443).await
}
async fn resolve_addrs_port(domain: &str, port: u16) -> Result<Vec<SocketAddr>> {
    let lookup = timeout(
        Duration::from_secs(3),
        tokio::net::lookup_host((domain, port)),
    )
    .await
    .map_err(|_| format!("Таймаут DNS {domain}"))?
    .map_err(|error| format!("DNS {domain}: {error}"))?;
    let mut ipv6 = Vec::new();
    let mut ipv4 = Vec::new();
    for address in lookup {
        match address.ip() {
            IpAddr::V6(_) => ipv6.push(address),
            IpAddr::V4(_) => ipv4.push(address),
        }
    }
    // IPv6 first: on some networks Telegram IPv4 fronts time out, while AAAA still answers.
    ipv6.extend(ipv4);
    if ipv6.is_empty() {
        Err(format!("DNS {domain}: нет адресов"))
    } else {
        Ok(ipv6)
    }
}
async fn resolve_ipv4(domain: &str) -> Result<Ipv4Addr> {
    resolve_addrs(domain)
        .await?
        .into_iter()
        .find_map(|address| match address.ip() {
            IpAddr::V4(ip) => Some(ip),
            IpAddr::V6(_) => None,
        })
        .ok_or_else(|| format!("DNS {domain}: нет IPv4"))
}
async fn connect_addrs(addrs: Vec<SocketAddr>) -> Result<TcpStream> {
    if addrs.is_empty() {
        return Err("нет адресов для подключения".into());
    }
    let mut jobs = JoinSet::new();
    let has_ipv6 = addrs.iter().any(SocketAddr::is_ipv6);
    for address in addrs {
        let delay = if has_ipv6 && address.is_ipv4() {
            Duration::from_millis(250)
        } else {
            Duration::ZERO
        };
        jobs.spawn(async move {
            if !delay.is_zero() {
                tokio::time::sleep(delay).await;
            }
            match timeout(TCP_CONNECT, TcpStream::connect(address)).await {
                Ok(result) => result,
                Err(_) => Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    format!("таймаут TCP {address}"),
                )),
            }
        });
    }
    let mut last_error = "не удалось подключиться".to_owned();
    while let Some(result) = jobs.join_next().await {
        match result {
            Ok(Ok(tcp)) => {
                jobs.abort_all();
                configure_upstream(&tcp);
                return Ok(tcp);
            }
            Ok(Err(error)) => last_error = error.to_string(),
            Err(_) => {}
        }
    }
    Err(last_error)
}
async fn connect_ipv4(ip: Ipv4Addr) -> Result<TcpStream> {
    connect_addrs(vec![SocketAddr::from((ip, 443))]).await
}
async fn connect_domain(domain: &str) -> Result<TcpStream> {
    connect_addrs(resolve_addrs(domain).await?).await
}
async fn connect_family(addrs: Vec<SocketAddr>, ipv6: bool) -> Result<TcpStream> {
    let filtered = addrs
        .into_iter()
        .filter(|address| address.is_ipv6() == ipv6)
        .collect::<Vec<_>>();
    if filtered.is_empty() {
        Err(if ipv6 {
            "нет IPv6".into()
        } else {
            "нет IPv4".into()
        })
    } else {
        connect_addrs(filtered).await
    }
}
async fn open_ws(route: &Route, tcp: TcpStream, tls: bool) -> Result<Socket> {
    let mut request = format!(
        "{}://{}/apiws",
        if tls && route.sni == route.host {
            "wss"
        } else {
            "ws"
        },
        route.host
    )
    .into_client_request()
    .map_err(|e| e.to_string())?;
    request
        .headers_mut()
        .insert("Sec-WebSocket-Protocol", HeaderValue::from_static("binary"));
    if !tls {
        let (ws, _) =
            client_async_with_config(request, MaybeTlsStream::Plain(tcp), Some(ws_config()))
                .await
                .map_err(|e| format!("WS · {e}"))?;
        return Ok(ws);
    }
    if route.sni == route.host {
        let (ws, _) = client_async_tls_with_config(request, tcp, Some(ws_config()), None)
            .await
            .map_err(|e| format!("TLS/WSS · {e}"))?;
        Ok(ws)
    } else {
        let connector = native_tls::TlsConnector::builder()
            .danger_accept_invalid_hostnames(true)
            .build()
            .map_err(|e| e.to_string())?;
        let tls = tokio_native_tls::TlsConnector::from(connector)
            .connect(&route.sni, tcp)
            .await
            .map_err(|e| format!("TLS SNI {} · {e}", route.sni))?;
        verify_telegram_certificate(&tls)?;
        let (ws, _) =
            client_async_with_config(request, MaybeTlsStream::NativeTls(tls), Some(ws_config()))
                .await
                .map_err(|e| format!("WSS Host {} · {e}", route.host))?;
        Ok(ws)
    }
}
fn format_addrs(addrs: &[SocketAddr]) -> String {
    addrs
        .iter()
        .map(|address| address.ip().to_string())
        .collect::<Vec<_>>()
        .join(",")
}
fn verify_telegram_certificate(tls: &tokio_native_tls::TlsStream<TcpStream>) -> Result<()> {
    let certificate = tls
        .get_ref()
        .peer_certificate()
        .map_err(|error| format!("сертификат · {error}"))?
        .ok_or_else(|| "сервер не прислал сертификат".to_owned())?;
    let der = certificate
        .to_der()
        .map_err(|error| format!("сертификат DER · {error}"))?;
    let text = String::from_utf8_lossy(&der);
    if text.contains("telegram.org") {
        Ok(())
    } else {
        Err("сертификат не принадлежит telegram.org".into())
    }
}
fn dc_label(dc: i16) -> String {
    format!(
        "DC{}{}",
        dc.unsigned_abs(),
        if dc < 0 { " медиа" } else { "" }
    )
}
async fn open_cf_port(
    route: &Route,
    port: u16,
    stage: Arc<Mutex<&'static str>>,
    peer: Arc<Mutex<String>>,
    dns: Arc<Mutex<String>>,
) -> Result<Socket> {
    let tls = port == 443;
    *stage.lock().unwrap() = "DNS";
    let addrs = resolve_addrs_port(&route.host, port).await?;
    *dns.lock().unwrap() = format_addrs(&addrs);
    *stage.lock().unwrap() = "TCP";
    let mut jobs = JoinSet::new();
    let mut last_error = format!("нет ответа на порту {port}");
    for ipv6 in [true, false] {
        let addrs = addrs.clone();
        let route = route.clone();
        let stage = stage.clone();
        let peer = peer.clone();
        jobs.spawn(async move {
            let tcp = connect_family(addrs, ipv6).await?;
            if let Ok(address) = tcp.peer_addr() {
                *peer.lock().unwrap() = address.to_string();
            }
            *stage.lock().unwrap() = if tls { "TLS" } else { "WS" };
            timeout(Duration::from_secs(3), open_ws(&route, tcp, tls))
                .await
                .map_err(|_| format!("таймаут {}:{port}", if tls { "TLS" } else { "WS" }))?
        });
    }
    while let Some(result) = jobs.join_next().await {
        match result {
            Ok(Ok(ws)) => {
                jobs.abort_all();
                return Ok(ws);
            }
            Ok(Err(error)) => last_error = error,
            Err(_) => {}
        }
    }
    Err(last_error)
}

async fn open_cf_route(
    route: &Route,
    stage: Arc<Mutex<&'static str>>,
    peer: Arc<Mutex<String>>,
    dns: Arc<Mutex<String>>,
) -> Result<Socket> {
    let cached = cf_ports().lock().unwrap().get(&route.host).copied();
    let [first_port, second_port] = cf_port_order(cached);
    let mut jobs = JoinSet::new();
    for (index, port) in [first_port, second_port].into_iter().enumerate() {
        let route = route.clone();
        let stage = stage.clone();
        let peer = peer.clone();
        let dns = dns.clone();
        jobs.spawn(async move {
            if index != 0 {
                tokio::time::sleep(SAVED_ROUTE_HEDGE).await;
            }
            let result = open_cf_port(&route, port, stage, peer, dns).await;
            (port, result)
        });
    }
    let mut last_error = "нет маршрута Cloudflare".to_owned();
    while let Some(result) = jobs.join_next().await {
        match result {
            Ok((port, Ok(ws))) => {
                jobs.abort_all();
                remember_cf_port(&route.host, port);
                return Ok(ws);
            }
            Ok((port, Err(error))) => last_error = format!("порт {port} · {error}"),
            Err(_) => {}
        }
    }
    Err(last_error)
}
async fn websocket_route(route: &Route) -> Result<Socket> {
    let started = tokio::time::Instant::now();
    let stage = Arc::new(Mutex::new("старт"));
    let peer = Arc::new(Mutex::new(String::new()));
    let dns = Arc::new(Mutex::new(String::new()));
    let attempt = {
        let stage = stage.clone();
        let peer = peer.clone();
        let dns = dns.clone();
        let route = route.clone();
        async move {
            *stage.lock().unwrap() = "DNS";
            if is_cf_host(&route.host) {
                // Race IPv6 and IPv4. If TLS on 443 hangs, fall back to WS port 80.
                return open_cf_route(&route, stage.clone(), peer.clone(), dns.clone()).await;
            }
            let tcp = match route.ip {
                Some(ip) => {
                    *dns.lock().unwrap() = ip.to_string();
                    *stage.lock().unwrap() = "TCP";
                    connect_ipv4(ip)
                        .await
                        .map_err(|error| format!("TCP {ip}:443 · {error}"))?
                }
                None => {
                    // Connect to the DC host itself. For DC2/DC4 the reachable
                    // address is often IPv6, while SNI kws2/kws4 is dropped.
                    let addrs = resolve_addrs(&route.host).await?;
                    *dns.lock().unwrap() = format_addrs(&addrs);
                    *stage.lock().unwrap() = "TCP";
                    connect_addrs(addrs)
                        .await
                        .map_err(|error| format!("TCP {} · {error}", route.host))?
                }
            };
            if let Ok(address) = tcp.peer_addr() {
                *peer.lock().unwrap() = address.to_string();
            }
            *stage.lock().unwrap() = "TLS";
            open_ws(&route, tcp, true).await
        }
    };
    let budget = if is_cf_host(&route.host) {
        Duration::from_secs(16)
    } else {
        CONNECT
    };
    match timeout(budget, attempt).await {
        Ok(Ok(ws)) => Ok(ws),
        Ok(Err(error)) => Err(format!(
            "{} · этап {} · DNS [{}] · peer {} · {} мс · {error}",
            route.label(),
            stage.lock().unwrap().clone(),
            dns.lock().unwrap().clone(),
            {
                let peer = peer.lock().unwrap().clone();
                if peer.is_empty() {
                    "-".into()
                } else {
                    peer
                }
            },
            started.elapsed().as_millis()
        )),
        Err(_) => Err(format!(
            "{} · таймаут {}с на этапе {} · DNS [{}] · peer {} · {} мс",
            route.label(),
            budget.as_secs(),
            stage.lock().unwrap().clone(),
            dns.lock().unwrap().clone(),
            {
                let peer = peer.lock().unwrap().clone();
                if peer.is_empty() {
                    "-".into()
                } else {
                    peer
                }
            },
            started.elapsed().as_millis()
        )),
    }
}
async fn candidate_routes(
    dc: i16,
    preferred: Option<Route>,
    extra_fronts: &[Ipv4Addr],
    hint_cf: Option<&str>,
) -> Vec<Route> {
    let id = dc.unsigned_abs();
    let mut candidates = Vec::new();
    if let Some(route) = preferred {
        candidates.push(route);
    }
    // Friend's log: DC2/DC4 addresses time out on TCP, including IPv6.
    // Cloudflare fronts stay reachable when Telegram DC2/DC4 IPs are dropped.
    // Direct DNS and Cloudflare race together. On some networks Telegram IPv4
    // answers slowly or not at all, while the CF front opens immediately.
    for domain in ws_domains(dc) {
        push_route(&mut candidates, &domain, None);
    }
    if let Some(base) = hint_cf {
        push_route(&mut candidates, &cf_host(dc, base), None);
    }
    for base in CF_BASES.iter().take(3) {
        push_route(&mut candidates, &cf_host(dc, base), None);
    }
    for base in CF_BASES.iter().skip(3) {
        push_route(&mut candidates, &cf_host(dc, base), None);
    }
    for domain in ws_domains(dc) {
        if shared_front(id) {
            // Connect to the DC2/DC4 address, including IPv6, but present SNI kws5.
            // The kws5 IPv6 frontend answers foreign Host with 302, so it is not used here.
            push_fronted(&mut candidates, &domain, None, fronting_sni());
            push_fronted(
                &mut candidates,
                &domain,
                Some(Ipv4Addr::new(149, 154, 170, 100)),
                fronting_sni(),
            );
            push_fronted(
                &mut candidates,
                &domain,
                Some(Ipv4Addr::new(149, 154, 170, 96)),
                fronting_sni(),
            );
        }
        // System DNS first: Happy Eyeballs can pick IPv6 when IPv4 Telegram fronts are dropped.
        push_route(&mut candidates, &domain, None);
        if shared_front(id) {
            push_route(
                &mut candidates,
                &domain,
                Some(Ipv4Addr::new(149, 154, 167, 220)),
            );
            push_route(
                &mut candidates,
                &domain,
                Some(Ipv4Addr::new(149, 154, 167, 99)),
            );
            // DC2/DC4 IPv4 is dropped on some networks. DC5 fronts still present
            // a valid *.web.telegram.org certificate for kws2/kws4 and accept /apiws.
            for ip in extra_fronts.iter().copied().chain(cross_fronts()) {
                push_route(&mut candidates, &domain, Some(ip));
            }
        }
        if let Ok(ip) = resolve_ipv4(&domain).await {
            push_route(&mut candidates, &domain, Some(ip));
        }
        push_route(&mut candidates, &domain, Some(dc_front(id)));
        push_route(&mut candidates, &domain, Some(dc_ip(id)));
        if !shared_front(id) {
            for ip in extra_fronts.iter().copied().chain(cross_fronts()) {
                push_route(&mut candidates, &domain, Some(ip));
            }
        }
    }
    candidates
}
fn fallback_ips(dc: i16) -> Vec<Ipv4Addr> {
    let id = dc.unsigned_abs();
    let mut ips = Vec::new();
    if shared_front(id) {
        ips.push(Ipv4Addr::new(149, 154, 167, 220));
        ips.push(Ipv4Addr::new(149, 154, 167, 99));
    }
    ips.push(dc_front(id));
    ips.push(dc_ip(id));
    ips.dedup();
    ips
}
async fn connect_fallback(dc: i16) -> Result<TcpStream> {
    let mut jobs = JoinSet::new();
    let mut targets = Vec::new();
    for ip in fallback_ips(dc) {
        targets.push(ip.to_string());
        jobs.spawn(async move { connect_ipv4(ip).await });
    }
    for domain in ws_domains(dc) {
        targets.push(domain.clone());
        jobs.spawn(async move { connect_domain(&domain).await });
    }
    let finished = timeout(CONNECT, async {
        let mut last_error = "нет ответа".to_owned();
        while let Some(result) = jobs.join_next().await {
            match result {
                Ok(Ok(tcp)) => return Ok(tcp),
                Ok(Err(error)) => last_error = error,
                Err(_) => {}
            }
        }
        Err(last_error)
    })
    .await;
    jobs.abort_all();
    match finished {
        Ok(Ok(tcp)) => Ok(tcp),
        Ok(Err(error)) => Err(format!(
            "резервный TCP {} · цели [{}] · {error}",
            dc_label(dc),
            targets.join(",")
        )),
        Err(_) => Err(format!(
            "таймаут резервного TCP {} · цели [{}] · {}с",
            dc_label(dc),
            targets.join(","),
            CONNECT.as_secs()
        )),
    }
}
fn remember_probe_success(dc: i16, route: &Route, stats: &Stats) {
    if route.host.ends_with(".web.telegram.org") {
        if let Some(ip) = route.ip {
            stats.remember_front(ip);
        }
    }
    let confirmed = stats.confirmed.lock().unwrap().contains(&dc);
    let mut preferred = stats.preferred.lock().unwrap();
    let keep_saved = confirmed && preferred.get(&dc).is_some_and(|saved| saved != route);
    if !keep_saved {
        preferred.insert(dc, route.clone());
    }
    drop(preferred);
    stats
        .last_success
        .lock()
        .unwrap()
        .insert(dc, tokio::time::Instant::now());
    stats.persist_routes();
    stats.log(format!(
        "Проверка {}: WSS доступен · {}",
        dc_label(dc),
        route.label()
    ));
}
async fn probe_batch(
    dc: i16,
    routes: Vec<Route>,
    stats: &Stats,
    mut jobs: JoinSet<(Route, Result<Socket>)>,
    saved: Option<&Route>,
) -> Result<(Route, Socket)> {
    let mut last_error = "нет маршрутов".to_owned();
    for route in routes {
        jobs.spawn(async move {
            let result = websocket_route(&route).await;
            (route, result)
        });
    }
    let mut best: Option<(Route, Socket, (u32, u8))> = None;
    let mut settle_until = None;
    loop {
        let joined = if let Some(deadline) = settle_until {
            match timeout_at(deadline, jobs.join_next()).await {
                Ok(value) => value,
                Err(_) => break,
            }
        } else {
            jobs.join_next().await
        };
        let Some(result) = joined else {
            break;
        };
        match result {
            Ok((route, Ok(socket))) => {
                if Some(&route) == saved {
                    jobs.abort_all();
                    return Ok((route, socket));
                }
                let rank = route_rank(&route, socket_rtt_us(&socket));
                if best
                    .as_ref()
                    .map(|(_, _, best_rank)| rank < *best_rank)
                    .unwrap_or(true)
                {
                    best = Some((route, socket, rank));
                }
                if settle_until.is_none() {
                    settle_until = Some(tokio::time::Instant::now() + ROUTE_SETTLE);
                }
            }
            Ok((route, Err(error))) => {
                if Some(&route) == saved {
                    stats.route_failed(dc, &route);
                }
                last_error = error;
                stats.candidate_failure(dc, &last_error);
            }
            Err(_) => {}
        }
    }
    jobs.abort_all();
    best.map(|(route, socket, _)| (route, socket))
        .ok_or(last_error)
}
fn finish_probe(dc: i16, route: Route, socket: Socket, stats: &Stats) {
    remember_probe_success(dc, &route, stats);
    stats.keep_warm(dc, route, socket);
}
async fn probe_dc(dc: i16, stats: Arc<Stats>) {
    let saved = stats.preferred.lock().unwrap().get(&dc).cloned();
    let mut saved_jobs = JoinSet::new();
    if let Some(route) = saved.clone() {
        stats.log(format!(
            "Проверка {}: сохранённый маршрут · {}",
            dc_label(dc),
            route.label()
        ));
        saved_jobs.spawn(async move {
            let result = websocket_route(&route).await;
            (route, result)
        });
        match timeout(SAVED_ROUTE_HEDGE, saved_jobs.join_next()).await {
            Ok(Some(Ok((route, Ok(socket))))) => {
                finish_probe(dc, route, socket, &stats);
                return;
            }
            Ok(Some(Ok((route, Err(error))))) => {
                stats.route_failed(dc, &route);
                stats.candidate_failure(dc, &format!("сохранённый маршрут не сработал · {error}"));
            }
            _ => {}
        }
    }
    // The saved connection continues while alternatives are prepared. A quick
    // successful saved route never starts the broader search.
    let hint = stats.known_cf_base();
    let mut routes = candidate_routes(dc, None, &stats.known_fronts(), hint.as_deref()).await;
    routes.retain(|route| Some(route) != saved.as_ref());
    let fast = saved.is_some();
    let batch = if fast { 6 } else { 4 };
    let mut rest = routes.into_iter();
    let first = rest.by_ref().take(batch).collect();
    let mut last_error = match probe_batch(dc, first, &stats, saved_jobs, saved.as_ref()).await {
        Ok((route, socket)) => {
            finish_probe(dc, route, socket, &stats);
            return;
        }
        Err(error) => error,
    };
    if fast {
        for chunk in rest.collect::<Vec<_>>().chunks(6) {
            match probe_batch(dc, chunk.to_vec(), &stats, JoinSet::new(), None).await {
                Ok((route, socket)) => {
                    finish_probe(dc, route, socket, &stats);
                    return;
                }
                Err(error) => last_error = error,
            }
        }
    } else {
        for route in rest.take(6) {
            match websocket_route(&route).await {
                Ok(socket) => {
                    finish_probe(dc, route, socket, &stats);
                    return;
                }
                Err(error) => {
                    last_error = error;
                    stats.candidate_failure(dc, &last_error);
                }
            }
        }
    }
    stats.warning(format!(
        "Проверка {}: WSS недоступен ({last_error})",
        dc_label(dc)
    ));
}
async fn log_dns(stats: Arc<Stats>) {
    for domain in [
        "kws1.web.telegram.org",
        "kws2.web.telegram.org",
        "kws3.web.telegram.org",
        "kws4.web.telegram.org",
        "kws5.web.telegram.org",
        "kws2-1.web.telegram.org",
        "kws4-1.web.telegram.org",
    ] {
        match resolve_addrs(domain).await {
            Ok(addrs) => stats.log(format!("DNS {domain}: {}", format_addrs(&addrs))),
            Err(error) => stats.warning(format!("DNS {domain}: {error}")),
        }
    }
}
async fn probe_routes(stats: Arc<Stats>) {
    let saved = stats.saved_route_count();
    if saved > 0 {
        stats.log(format!(
            "Загружены сохранённые маршруты: {saved}. Сначала проверяем их."
        ));
    } else {
        stats.log("Проверяем доступность маршрутов Telegram.");
    }
    let dns = (saved == 0).then(|| tokio::spawn(log_dns(stats.clone())));
    let mut jobs = JoinSet::new();
    let mut dcs = vec![2i16, 4, 1, 3, 5];
    let mut media: Vec<_> = stats
        .preferred
        .lock()
        .unwrap()
        .keys()
        .copied()
        .filter(|dc| *dc < 0 && matches!(dc.unsigned_abs(), 1..=5 | 203))
        .collect();
    media.sort_unstable();
    dcs.extend(media);
    for dc in dcs {
        let stats = stats.clone();
        jobs.spawn(async move { probe_dc(dc, stats).await });
    }
    while jobs.join_next().await.is_some() {}
    if let Some(dns) = dns {
        let _ = dns.await;
    }
}
async fn open_limited(route: Route, limit: Arc<Semaphore>) -> (Route, Result<Socket>) {
    let result = async {
        let _permit = timeout(Duration::from_secs(8), limit.acquire_owned())
            .await
            .map_err(|_| "Очередь WSS")?
            .map_err(|e| e.to_string())?;
        websocket_route(&route).await
    }
    .await;
    (route, result)
}

async fn accept_socket(
    dc: i16,
    header: [u8; 64],
    secret: &[u8; 16],
    stats: &Stats,
    route: Route,
    mut ws: Socket,
) -> Result<Option<(Socket, Route, Tunnel)>> {
    let tunnel = Tunnel::new(header, secret)?;
    if timeout(
        Duration::from_secs(2),
        ws.send(Message::Binary(tunnel.init.to_vec().into())),
    )
    .await
    .is_ok_and(|result| result.is_ok())
    {
        Ok(Some((ws, route, tunnel)))
    } else {
        let error = format!("{}: не удалось открыть WSS {}", dc_label(dc), route.label());
        stats.route_failed(dc, &route);
        stats.candidate_failure(dc, &error);
        Ok(None)
    }
}

async fn spawn_route_race(
    dc: i16,
    stats: &Stats,
    excluded: Option<&Route>,
    skip: Option<&Route>,
    limit: &Arc<Semaphore>,
    jobs: &mut JoinSet<(Route, Result<Socket>)>,
) {
    let hint = stats.known_cf_base();
    let mut candidates = candidate_routes(dc, None, &stats.known_fronts(), hint.as_deref()).await;
    candidates.retain(|route| Some(route) != excluded && Some(route) != skip);
    candidates.sort_by_key(|route| stats.upload_priority(dc, route));
    for (index, route) in candidates.into_iter().enumerate() {
        let retry = stats
            .routes
            .lock()
            .unwrap()
            .get(&route)
            .is_some_and(|(_, until)| *until > tokio::time::Instant::now());
        let fast = is_cf_host(&route.host) || direct_telegram(&route);
        let delay = Duration::from_millis(if retry {
            3000 + (index as u64 * 200).min(800)
        } else if fast {
            0
        } else {
            1200 + (index as u64 * 50).min(400)
        });
        let limit = limit.clone();
        jobs.spawn(async move {
            if !delay.is_zero() {
                tokio::time::sleep(delay).await;
            }
            open_limited(route, limit).await
        });
    }
}

async fn take_raced_socket(
    dc: i16,
    header: [u8; 64],
    secret: &[u8; 16],
    stats: &Stats,
    joined: Option<std::result::Result<(Route, Result<Socket>), tokio::task::JoinError>>,
    last_error: &mut String,
) -> Result<Option<(Socket, Route, Tunnel)>> {
    let Some(Ok((route, connection))) = joined else {
        return Ok(None);
    };
    match connection {
        Ok(ws) => accept_socket(dc, header, secret, stats, route, ws).await,
        Err(error) => {
            if error != "Очередь WSS" {
                *last_error = format!("{}: {error}", dc_label(dc));
                stats.route_failed(dc, &route);
                stats.candidate_failure(dc, &error);
            }
            Ok(None)
        }
    }
}

async fn select_media_ws(
    dc: i16,
    header: [u8; 64],
    secret: &[u8; 16],
    stats: &Stats,
    excluded: Option<&Route>,
    preferred: Option<Route>,
    limit: Arc<Semaphore>,
) -> Result<(Socket, Route, Tunnel)> {
    let id = dc.unsigned_abs();
    let mut jobs = JoinSet::new();
    if let Some(route) = preferred.clone() {
        let limit = limit.clone();
        jobs.spawn(async move { open_limited(route, limit).await });
    }
    let mut race_started = !preferred
        .as_ref()
        .is_some_and(|route| direct_telegram(route) || stats.confirmed_route(dc, route));
    if race_started {
        spawn_route_race(dc, stats, excluded, preferred.as_ref(), &limit, &mut jobs).await;
    }
    let hedge = tokio::time::sleep(Duration::from_millis(650));
    tokio::pin!(hedge);
    let mut last_error = format!("DC{id}: маршруты WSS недоступны");
    let deadline = tokio::time::Instant::now() + Duration::from_secs(25);
    let mut best: Option<(Route, Socket, (u32, u8))> = None;
    let mut settle_until = None;
    loop {
        if tokio::time::Instant::now() >= deadline {
            break;
        }
        if !race_started && jobs.is_empty() {
            spawn_route_race(dc, stats, excluded, preferred.as_ref(), &limit, &mut jobs).await;
            race_started = true;
        }
        let wait_until = settle_until.unwrap_or(deadline).min(deadline);
        let joined = tokio::select! {
            _ = &mut hedge, if !race_started => {
                spawn_route_race(dc, stats, excluded, preferred.as_ref(), &limit, &mut jobs).await;
                race_started = true;
                continue;
            }
            result = timeout_at(wait_until, jobs.join_next()) => match result {
                Ok(Some(joined)) => joined,
                Ok(None) | Err(_) => break,
            }
        };
        match joined {
            Ok((route, Ok(socket))) => {
                let rtt = socket_rtt_us(&socket);
                if stats.confirmed_route(dc, &route)
                    || (direct_telegram(&route) && rtt <= FAST_ROUTE_RTT_US)
                {
                    if let Some(found) =
                        accept_socket(dc, header, secret, stats, route, socket).await?
                    {
                        jobs.abort_all();
                        return Ok(found);
                    }
                    last_error = format!("DC{id}: не удалось открыть прямой Telegram");
                    continue;
                }
                let rank = route_rank(&route, rtt);
                if best
                    .as_ref()
                    .map(|(_, _, best_rank)| rank < *best_rank)
                    .unwrap_or(true)
                {
                    best = Some((route, socket, rank));
                }
                if settle_until.is_none() {
                    settle_until = Some(tokio::time::Instant::now() + ROUTE_SETTLE);
                }
            }
            Ok((route, Err(error))) => {
                if error != "Очередь WSS" {
                    last_error = format!("{}: {error}", dc_label(dc));
                    stats.route_failed(dc, &route);
                    stats.candidate_failure(dc, &error);
                }
            }
            Err(_) => {}
        }
    }
    jobs.abort_all();
    let Some((route, socket, _)) = best else {
        return Err(last_error);
    };
    accept_socket(dc, header, secret, stats, route, socket)
        .await?
        .ok_or_else(|| format!("DC{id}: не удалось открыть выбранный маршрут"))
}

async fn select_ws(
    dc: i16,
    header: [u8; 64],
    secret: &[u8; 16],
    stats: &Stats,
    excluded: Option<&Route>,
) -> Result<(Socket, Route, Tunnel)> {
    // Only unused WebSockets are pooled. Every client still gets its own fresh
    // MTProto obfuscation header and stream ciphers.
    loop {
        let ready = stats
            .warm
            .lock()
            .unwrap()
            .get_mut(&dc)
            .and_then(|bucket| bucket.pop_front());
        let Some(mut ready) = ready else {
            break;
        };
        if ready.created.elapsed() < WARM_AGE
            && Some(&ready.route) != excluded
            && !(dc < 0
                && is_cf_host(&ready.route.host)
                && !stats.confirmed_route(dc, &ready.route))
            && ready.socket.next().now_or_never().is_none()
        {
            let tunnel = Tunnel::new(header, secret)?;
            if timeout(
                Duration::from_secs(2),
                ready
                    .socket
                    .send(Message::Binary(tunnel.init.to_vec().into())),
            )
            .await
            .is_ok_and(|result| result.is_ok())
            {
                return Ok((ready.socket, ready.route, tunnel));
            }
        }
    }
    let id = dc.unsigned_abs();
    let limit = stats
        .handshake_limit
        .get_or_init(|| Arc::new(Semaphore::new(32)))
        .clone();
    let preferred = stats
        .preferred_route(dc)
        .filter(|route| Some(route) != excluded);
    if dc < 0 {
        return select_media_ws(dc, header, secret, stats, excluded, preferred, limit).await;
    }
    if let Some(route) = preferred {
        let preferred_open = open_limited(route.clone(), limit.clone());
        tokio::pin!(preferred_open);
        let hedge = tokio::time::sleep(Duration::from_millis(900));
        tokio::pin!(hedge);
        let deadline = tokio::time::Instant::now() + Duration::from_secs(25);
        let mut preferred_done = false;
        let mut backups_started = false;
        let mut backups = JoinSet::new();
        let deadline_timer = tokio::time::sleep_until(deadline);
        tokio::pin!(deadline_timer);
        let mut last_error = format!("DC{id}: сохранённый маршрут недоступен");
        loop {
            tokio::select! {
                (opened, result) = &mut preferred_open, if !preferred_done => {
                    preferred_done = true;
                    match result {
                        Ok(ws) => {
                            if let Some(found) = accept_socket(dc, header, secret, stats, opened, ws).await? {
                                backups.abort_all();
                                return Ok(found);
                            }
                        }
                        Err(error) => {
                            last_error = format!("{}: {error}", dc_label(dc));
                            stats.route_failed(dc, &route);
                            stats.candidate_failure(dc, &format!("сохранённый маршрут не сработал · {error}"));
                        }
                    }
                    if !backups_started {
                        backups_started = true;
                        spawn_route_race(dc, stats, excluded, Some(&route), &limit, &mut backups).await;
                    }
                }
                _ = &mut hedge, if !preferred_done && !backups_started => {
                    backups_started = true;
                    spawn_route_race(dc, stats, excluded, Some(&route), &limit, &mut backups).await;
                }
                _ = &mut deadline_timer => {
                    backups.abort_all();
                    return Err(format!("DC{id}: истёк срок выбора маршрута"));
                }
                joined = backups.join_next(), if !backups.is_empty() => {
                    if let Some(found) = take_raced_socket(dc, header, secret, stats, joined, &mut last_error).await? {
                        backups.abort_all();
                        return Ok(found);
                    }
                }
            }
            if preferred_done && backups.is_empty() {
                return Err(last_error);
            }
            if tokio::time::Instant::now() >= deadline {
                backups.abort_all();
                return Err(format!("DC{id}: истёк срок выбора маршрута"));
            }
        }
    }
    let mut routes = JoinSet::new();
    spawn_route_race(dc, stats, excluded, None, &limit, &mut routes).await;
    let result = timeout(Duration::from_secs(25), async {
        let mut last_error = format!("DC{id}: маршруты WSS недоступны");
        while let Some(joined) = routes.join_next().await {
            if let Some(found) =
                take_raced_socket(dc, header, secret, stats, Some(joined), &mut last_error).await?
            {
                return Ok(found);
            }
        }
        Err(last_error)
    })
    .await;
    routes.abort_all();
    result.map_err(|_| format!("DC{id}: истёк срок выбора маршрута"))?
}
async fn bridge_ws(
    local: &mut TcpStream,
    ws: Socket,
    tunnel: Tunnel,
    stats: &Stats,
    route: &Route,
    committed: &AtomicBool,
) -> Result<()> {
    let Tunnel {
        dc,
        tag,
        mut from_client,
        mut to_client,
        mut to_server,
        mut from_server,
        ..
    } = tunnel;
    let (mut local_read, mut local_write) = local.split();
    let upstream_socket = ws.get_ref().get_ref().as_raw_socket() as usize;
    let (mut ws_sink, mut ws_stream) = ws.split();
    let (first_tx, mut first_rx) = watch::channel(None::<tokio::time::Instant>);
    let (ctrl_tx, mut ctrl_rx) = tokio::sync::mpsc::channel::<Message>(8);
    let received = AtomicBool::new(false);

    let upload = async {
        let read_chunk = if dc < 0 { 512 * 1024 } else { 64 * 1024 };
        let mut pending = BytesMut::with_capacity(read_chunk);
        let mut sent = false;
        let mut sample_started = tokio::time::Instant::now();
        let mut previous_info = tcp_info(upstream_socket);
        let mut sampled_bytes = 0u64;
        loop {
            tokio::select! {
                ctrl = ctrl_rx.recv() => {
                    let Some(message) = ctrl else { return Ok(()); };
                    timeout(IO, ws_sink.send(message))
                        .await
                        .map_err(|_| "Таймаут служебного кадра WSS")?
                        .map_err(|e| e.to_string())?;
                }
                read=local_read.read_buf(&mut pending) => {
                    let Ok(count)=read else {return Ok(())};
                    if count==0 {return Ok(());}
                    committed.store(true,Ordering::Relaxed);
                    let mut offset=pending.len()-count;
                    loop {
                        from_client.apply_keystream(&mut pending[offset..]);
                        // Each WebSocket frame contains one MTProto transport packet.
                        // split_to/freeze transfers the buffer without copying the payload.
                        let mut batch_bytes = 0u64;
                        while let Some(size)=match packet_length(tag,&pending) {Ok(size)=>size,Err(_)=>return Ok(())} {
                            let mut packet=pending.split_to(size);
                            to_server.apply_keystream(&mut packet);
                            timeout(IO,ws_sink.feed(Message::Binary(packet.freeze())))
                                .await.map_err(|_|"Таймаут записи WSS")?.map_err(|e|e.to_string())?;
                            batch_bytes += size as u64;
                        }
                        if batch_bytes > 0 {
                            timeout(IO,ws_sink.flush()).await.map_err(|_|"Таймаут отправки WSS")?.map_err(|e|e.to_string())?;
                            stats.uploaded.fetch_add(batch_bytes, Ordering::Relaxed);
                            sampled_bytes += batch_bytes;
                            if sample_started.elapsed() >= UPLOAD_SAMPLE && sampled_bytes >= UPLOAD_MIN_BYTES {
                                if let Some(current) = tcp_info(upstream_socket) {
                                    if received.load(Ordering::Relaxed) {
                                        if let Some(previous) = &previous_info {
                                            stats.observe_upload(dc, route, previous, &current, sample_started.elapsed());
                                        }
                                    }
                                    previous_info = Some(current);
                                } else {
                                    previous_info = None;
                                }
                                stats.recent_upload.lock().unwrap().insert(dc, tokio::time::Instant::now());
                                sample_started = tokio::time::Instant::now();
                                sampled_bytes = 0;
                            }
                            if !sent {
                                sent=true;
                                first_tx.send_replace(Some(tokio::time::Instant::now()+Duration::from_secs(20)));
                            }
                        }
                        pending.reserve(read_chunk);
                        match local_read.try_read_buf(&mut pending) {
                            Ok(0) => return Ok(()),
                            Ok(n) => offset = pending.len() - n,
                            Err(error) if error.kind() == io::ErrorKind::WouldBlock => break,
                            Err(_) => return Ok(()),
                        }
                    }
                }
            }
        }
    };
    let download = async {
        let mut deadline = None;
        loop {
            tokio::select! {
                message=ws_stream.next() => {
                    let message=message.ok_or("WSS закрыт")?.map_err(|e|e.to_string())?;
                    match message {
                        Message::Binary(data)=>{
                            committed.store(true,Ordering::Relaxed);
                            if !received.swap(true,Ordering::Relaxed) {
                                stats.route_succeeded(dc,route);
                                stats.limited_log(format!("wss:{dc}"),Level::Success,
                                    format!("DC{}{} · WSS: получен ответ Telegram",dc.unsigned_abs(),if dc<0 {" (медиа)"} else {""}));
                            }
                            deadline=None;
                            let mut data=data.try_into_mut().unwrap_or_else(|data|BytesMut::from(data.as_ref()));
                            from_server.apply_keystream(&mut data);
                            to_client.apply_keystream(&mut data);
                            if !timeout(IO,local_write.write_all(&data)).await.is_ok_and(|result|result.is_ok()) {return Ok(());}
                            stats.bytes.fetch_add(data.len() as u64,Ordering::Relaxed);
                        }
                        Message::Close(frame)=>{
                            let normal=frame.as_ref().is_some_and(|frame|matches!(frame.code,
                                tokio_tungstenite::tungstenite::protocol::frame::coding::CloseCode::Normal
                                | tokio_tungstenite::tungstenite::protocol::frame::coding::CloseCode::Away));
                            return if normal && received.load(Ordering::Relaxed) {Ok(())} else {Err("Удалённый сервер закрыл WSS".into())};
                        }
                        Message::Ping(payload) => {
                            let _ = ctrl_tx.try_send(Message::Pong(payload));
                        }
                        // Incoming Pong is ignored. Telegram's MTProto session owns keepalive;
                        // unsolicited WS Ping can reset its gateway.
                        _=>{}
                    }
                }
                changed=first_rx.changed(), if !received.load(Ordering::Relaxed) => {
                    if changed.is_err(){return Ok(());}
                    deadline=*first_rx.borrow_and_update();
                }
                _=async { if let Some(deadline)=deadline {tokio::time::sleep_until(deadline).await;} else {std::future::pending::<()>().await;} }=>{
                    return Err("Дата-центр не ответил на первый запрос".into());
                }
            }
        }
    };
    tokio::select! { result=upload=>result, result=download=>result }
}
async fn bridge_tcp(
    mut local: TcpStream,
    mut remote: TcpStream,
    mut tunnel: Tunnel,
    stats: &Stats,
) -> Result<()> {
    timeout(IO, remote.write_all(&tunnel.init))
        .await
        .map_err(|_| "Таймаут TCP init")?
        .map_err(|e| e.to_string())?;
    configure_upstream(&remote);
    let (mut lr, mut lw) = local.split();
    let (mut rr, mut rw) = remote.split();
    let mut up = vec![0; 256 * 1024];
    let mut down = vec![0; 65536];
    let upload = async {
        loop {
            let n = lr.read(&mut up).await?;
            if n == 0 {
                return Ok::<(), io::Error>(());
            }
            tunnel.from_client.apply_keystream(&mut up[..n]);
            tunnel.to_server.apply_keystream(&mut up[..n]);
            timeout(IO, rw.write_all(&up[..n])).await??;
            stats.uploaded.fetch_add(n as u64, Ordering::Relaxed);
        }
    };
    let download = async {
        loop {
            let n = rr.read(&mut down).await?;
            if n == 0 {
                return Ok::<(), io::Error>(());
            }
            tunnel.from_server.apply_keystream(&mut down[..n]);
            tunnel.to_client.apply_keystream(&mut down[..n]);
            timeout(IO, lw.write_all(&down[..n])).await??;
            stats.bytes.fetch_add(n as u64, Ordering::Relaxed);
        }
    };
    tokio::select! { result = upload => result, result = download => result }
        .map_err(|e| e.to_string())
}
enum Upstream {
    Ws(Socket, Route, Tunnel),
    Tcp(TcpStream),
}

async fn select_upstream(
    dc: i16,
    header: [u8; 64],
    secret: &[u8; 16],
    stats: &Stats,
    excluded: Option<&Route>,
) -> Result<Upstream> {
    let (wake, ready) = tokio::sync::oneshot::channel::<()>();
    let fallback = async {
        tokio::select! {
            _=tokio::time::sleep(Duration::from_secs(3))=>{},
            _=ready=>{},
        }
        connect_fallback(dc).await
    };
    let selection = select_ws(dc, header, secret, stats, excluded);
    tokio::pin!(fallback, selection);
    let mut prepared = None;
    let ws = tokio::select! {
        result=&mut selection=>result,
        tcp=&mut fallback=>{prepared=Some(tcp);selection.await}
    };
    if let Ok((ws, route, tunnel)) = ws {
        return Ok(Upstream::Ws(ws, route, tunnel));
    }
    let ws_error = ws
        .err()
        .unwrap_or_else(|| format!("DC{}: WSS недоступен", dc.unsigned_abs()));
    let _ = wake.send(());
    let remote = match prepared {
        Some(result) => result,
        None => fallback.await,
    }
    .map_err(|error| format!("{ws_error}; {error}"))?;
    stats.limited_log(
        format!("tcp:{dc}"),
        Level::Info,
        format!(
            "{} · WSS недоступен, используется резервное TCP · {ws_error}",
            dc_label(dc)
        ),
    );
    Ok(Upstream::Tcp(remote))
}

async fn session(mut local: TcpStream, secret: [u8; 16], stats: Arc<Stats>) -> Result<()> {
    let _ = local.set_nodelay(true);
    let mut header = [0; 64];
    if !timeout(IO, local.read_exact(&mut header))
        .await
        .is_ok_and(|result| result.is_ok())
    {
        return Ok(());
    }
    let dc = match Tunnel::new(header, &secret) {
        Ok(tunnel) => tunnel.dc,
        Err(error) => {
            stats.limited_log(
                "handshake".into(),
                Level::Warning,
                format!("Локальный handshake отклонён: {error}"),
            );
            return Ok(());
        }
    };
    stats.client_handshakes.fetch_add(1, Ordering::Relaxed);
    stats.limited_log(
        format!("client:{dc}"),
        Level::Info,
        format!("Telegram открыл локальное соединение · {}", dc_label(dc)),
    );
    let mut excluded = None;
    loop {
        match select_upstream(dc, header, &secret, &stats, excluded.as_ref()).await? {
            Upstream::Ws(ws, route, tunnel) => {
                stats.active.fetch_add(1, Ordering::Relaxed);
                let _guard = Active(stats.clone());
                let committed = AtomicBool::new(false);
                let result = bridge_ws(&mut local, ws, tunnel, &stats, &route, &committed).await;
                if result.is_err() {
                    stats.route_failed(dc, &route);
                    if !committed.load(Ordering::Relaxed) && excluded.is_none() {
                        // Only retry transparently before any application bytes
                        // were consumed or sent. Never replay encrypted messages.
                        excluded = Some(route);
                        stats.limited_log(
                            format!("retry:{dc}"),
                            Level::Info,
                            format!(
                                "DC{} · переключаем маршрут до передачи данных",
                                dc.unsigned_abs()
                            ),
                        );
                        continue;
                    }
                }
                return result;
            }
            Upstream::Tcp(remote) => {
                let tunnel = Tunnel::new(header, &secret)?;
                stats.active.fetch_add(1, Ordering::Relaxed);
                let _guard = Active(stats.clone());
                return bridge_tcp(local, remote, tunnel, &stats).await;
            }
        }
    }
}
pub async fn run(
    preferred_port: u16,
    secret: [u8; 16],
    mut stop: watch::Receiver<bool>,
    stats: Arc<Stats>,
    ready: std::sync::mpsc::Sender<Result<u16>>,
    data: PathBuf,
) {
    stats.log_limits.lock().unwrap().clear();
    stats.load_routes(data.join("routes"));
    let listener = match TcpListener::bind((Ipv4Addr::LOCALHOST, preferred_port)).await {
        Ok(listener) => Ok(listener),
        Err(_) => TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await,
    };
    let listener = match listener {
        Ok(v) => v,
        Err(e) => {
            let _ = ready.send(Err(e.to_string()));
            return;
        }
    };
    let port = listener.local_addr().unwrap().port();
    let _ = ready.send(Ok(port));
    stats.log(format!("Локальный MTProto · 127.0.0.1:{port}"));
    stats.probing.store(true, Ordering::Relaxed);
    tokio::spawn({
        let stats = stats.clone();
        async move {
            probe_routes(stats.clone()).await;
            stats.probing.store(false, Ordering::Relaxed);
        }
    });
    let limit = Arc::new(Semaphore::new(128));
    let mut sessions = JoinSet::new();
    let mut warm_jobs = JoinSet::new();
    let mut warming = HashSet::new();
    let mut warm_retry = HashMap::new();
    let mut warm_check = interval(Duration::from_secs(2));
    loop {
        tokio::select! {
            _ = stop.changed() => break,
            _ = sessions.join_next(), if !sessions.is_empty() => {},
            result = warm_jobs.join_next(), if !warm_jobs.is_empty() => {
                if let Some(Ok((dc, route, result))) = result {
                    warming.remove(&dc);
                    if let Ok(socket) = result {
                        warm_retry.remove(&dc);
                        if stats.preferred.lock().unwrap().get(&dc) == Some(&route) {
                            let target = stats.warm_target(dc);
                            let mut warm = stats.warm.lock().unwrap();
                            let bucket = warm.entry(dc).or_default();
                            bucket.push_back(WarmSocket { route, socket, created: tokio::time::Instant::now() });
                            while bucket.len() > target { bucket.pop_front(); }
                        }
                    } else {
                        warm_retry.insert(dc, tokio::time::Instant::now() + Duration::from_secs(20));
                    }
                }
            }
            _ = warm_check.tick() => {
                let recent = stats.last_success.lock().unwrap().clone();
                let preferred = stats.preferred.lock().unwrap().clone();
                let mut warm = stats.warm.lock().unwrap();
                warm.retain(|dc, bucket| {
                    let target = stats.warm_target(*dc);
                    while bucket.len() > target { bucket.pop_front(); }
                    bucket.retain(|entry| entry.created.elapsed() < WARM_AGE
                        && preferred.get(dc) == Some(&entry.route)
                        && recent.get(dc).is_some_and(|last| last.elapsed() < WARM_ACTIVITY));
                    !bucket.is_empty()
                });
                let limit = stats.handshake_limit.get_or_init(|| Arc::new(Semaphore::new(32)));
                for (dc, route) in preferred {
                    let fresh = warm.get(&dc).map_or(0, |bucket| bucket.iter().filter(|entry| entry.created.elapsed() < WARM_REFRESH).count());
                    if fresh >= stats.warm_target(dc) || warming.contains(&dc)
                        || warm_retry.get(&dc).is_some_and(|until| *until > tokio::time::Instant::now())
                        || !recent.get(&dc).is_some_and(|last| last.elapsed() < WARM_ACTIVITY) {
                        continue;
                    }
                    // Reserve most handshake slots for actual client requests.
                    if warm_jobs.len() >= 4 || limit.available_permits() <= 8 { break; }
                    let Ok(permit) = limit.clone().try_acquire_owned() else { break; };
                    warming.insert(dc);
                    warm_jobs.spawn(async move {
                        let _permit = permit;
                        let result = websocket_route(&route).await;
                        (dc, route, result)
                    });
                }
            },
            connection = listener.accept() => match connection {
                Ok((socket,_)) => {
                    let Ok(permit)=limit.clone().try_acquire_owned() else { continue };
                    let stats=stats.clone();
                    stats.total.fetch_add(1, Ordering::Relaxed);
                    sessions.spawn(async move {
                        let _permit=permit;
                        if let Err(e)=session(socket,secret,stats.clone()).await {
                            stats.errors.fetch_add(1,Ordering::Relaxed);
                            stats.limited_log("disconnect".into(),Level::Warning,format!("Соединение завершено: {e}. Повторное подключение выполняет Telegram."));
                        }
                    });
                }
                Err(e) => { stats.log(format!("Ошибка приёма соединения: {e}")); tokio::time::sleep(Duration::from_millis(250)).await; }
            }
        }
    }
    warm_jobs.shutdown().await;
    stats.warm.lock().unwrap().clear();
    sessions.shutdown().await;
    stats.probing.store(false, Ordering::Relaxed);
    stats.log("Прокси остановлен.");
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::protocol::Cipher;
    use ctr::cipher::KeyIvInit;
    use rand::{rngs::OsRng, RngCore};
    use sha2::{Digest, Sha256};
    #[test]
    fn dc2_and_dc4_use_shared_websocket_front() {
        assert!(shared_front(2));
        assert!(shared_front(4));
        assert!(shared_front(203));
        assert!(!shared_front(1));
        assert!(!shared_front(5));
        assert!(fallback_ips(2).contains(&Ipv4Addr::new(149, 154, 167, 220)));
        assert!(!fallback_ips(5).contains(&Ipv4Addr::new(149, 154, 167, 220)));
        assert_eq!(ws_domains(-5)[0], "kws5-1.web.telegram.org");
        assert_eq!(ws_domains(2)[0], "kws2.web.telegram.org");
    }

    #[tokio::test]
    async fn candidate_routes_keep_dc5_off_dc2_front() {
        let routes = candidate_routes(5, None, &[], None).await;
        assert!(!routes.is_empty());
        assert!(routes
            .iter()
            .all(|route| route.ip != Some(Ipv4Addr::new(149, 154, 167, 220))));
        let dc2 = candidate_routes(2, None, &[], None).await;
        assert!(dc2
            .iter()
            .any(|route| route.ip == Some(Ipv4Addr::new(149, 154, 167, 220))));
        assert!(dc2
            .iter()
            .any(|route| route.host == "kws2.web.telegram.org" && route.ip.is_none()));
        assert!(dc2
            .iter()
            .any(|route| route.host == "kws2.pclead.co.uk" && route.ip.is_none()));
        assert!(routes
            .iter()
            .any(|route| route.host == "kws5.pclead.co.uk" && route.ip.is_none()));
        assert!(dc2.iter().any(|route| {
            route.host == "kws2.web.telegram.org" && route.sni == "kws5.web.telegram.org"
        }));
        assert!(dc2
            .iter()
            .any(|route| route.ip == Some(Ipv4Addr::new(149, 154, 170, 100))));
        assert!(routes
            .iter()
            .any(|route| route.host == "kws5.web.telegram.org" && route.ip.is_none()));
    }

    #[test]
    fn unsuccessful_candidates_are_informational_and_grouped_by_dc() {
        let stats = Stats::default();
        stats.candidate_failure(-2, "TLS -2146893048");
        stats.candidate_failure(-2, "другой маршрут недоступен");
        stats.candidate_failure(4, "таймаут");
        stats.warning("Все маршруты недоступны");
        let logs = stats.logs.lock().unwrap();
        assert_eq!(logs.len(), 3);
        assert!(matches!(logs[0].level, Level::Info));
        assert!(matches!(logs[1].level, Level::Info));
        assert!(matches!(logs[2].level, Level::Warning));
    }

    #[test]
    fn frequent_network_events_are_rate_limited() {
        let stats = Stats::default();
        for _ in 0..100 {
            stats.limited_log("wss:2".into(), Level::Success, "DC2 · WSS".into());
        }
        stats.log("Автозапуск Windows включён.");
        assert_eq!(stats.logs.lock().unwrap().len(), 2);
    }

    fn upload_sample(rate_mbps: u64, saturated: bool, sequence: u32) -> UploadSample {
        UploadSample {
            updated: tokio::time::Instant::now()
                - Duration::from_secs(60 - u64::from(sequence) * 3),
            rate_bps: rate_mbps * 1_000_000,
            saturated,
            active_connections: 4,
        }
    }

    #[test]
    fn single_fluctuation_does_not_remove_working_route() {
        let stats = Stats::default();
        let route = Route::new("current", None);
        stats.route_succeeded(2, &route);
        for (index, rate) in [42, 3, 42, 2, 45, 3].into_iter().enumerate() {
            stats.record_upload_sample(2, &route, upload_sample(rate, true, index as u32));
        }
        assert_eq!(stats.preferred_route(2), Some(route));
        assert!(stats.logs.lock().unwrap().is_empty());
    }

    #[test]
    fn switch_requires_sustained_measured_improvement_and_rejects_small_gain() {
        let stats = Stats::default();
        let current = Route::new("current", None);
        let candidate = Route::new("candidate", None);
        stats.route_succeeded(2, &current);
        for (i, rate) in [10, 11, 12].into_iter().enumerate() {
            stats.record_upload_sample(2, &current, upload_sample(rate, true, i as u32));
        }
        for (i, rate) in [12, 12, 13].into_iter().enumerate() {
            stats.record_upload_sample(2, &candidate, upload_sample(rate, true, i as u32));
        }
        assert_eq!(stats.preferred_route(2), Some(current.clone()));
        stats.route_succeeded(2, &candidate);
        assert_eq!(stats.preferred_route(2), Some(current.clone()));
        stats.record_upload_sample(2, &candidate, upload_sample(30, true, 3));
        assert_eq!(stats.preferred_route(2), Some(current.clone()));
        stats.record_upload_sample(2, &candidate, upload_sample(30, true, 4));
        stats.record_upload_sample(2, &candidate, upload_sample(30, true, 5));
        stats.record_upload_sample(2, &candidate, upload_sample(31, true, 6));
        assert_eq!(stats.preferred_route(2), Some(candidate.clone()));
        stats.route_succeeded(2, &current);
        assert_eq!(stats.preferred_route(2), Some(candidate));
        assert_eq!(
            stats
                .logs
                .lock()
                .unwrap()
                .iter()
                .filter(|entry| matches!(entry.level, Level::Success))
                .count(),
            1
        );
    }

    #[test]
    fn application_pacing_and_stale_or_other_dc_measurements_do_not_switch_route() {
        let stats = Stats::default();
        let current = Route::new("current", None);
        let candidate = Route::new("candidate", None);
        stats.route_succeeded(2, &current);
        for i in 0..3 {
            stats.record_upload_sample(2, &current, upload_sample(2, false, i));
            stats.record_upload_sample(2, &candidate, upload_sample(80, true, i));
        }
        assert_eq!(stats.preferred_route(2), Some(current.clone()));
        stats.upload_quality.lock().unwrap().clear();
        for i in 0..3 {
            stats.record_upload_sample(2, &current, upload_sample(5, true, i));
            stats.record_upload_sample(-2, &candidate, upload_sample(100, true, i));
            let mut stale = upload_sample(100, true, i);
            stale.updated = tokio::time::Instant::now()
                - WARM_ACTIVITY
                - Duration::from_secs(10 - u64::from(i) * 3);
            stats.record_upload_sample(2, &candidate, stale);
        }
        assert_eq!(stats.preferred_route(2), Some(current));
    }

    #[test]
    fn overlapping_samples_and_different_load_are_not_comparable() {
        let stats = Stats::default();
        let current = Route::new("current", None);
        let candidate = Route::new("candidate", None);
        stats.route_succeeded(2, &current);
        for i in 0..3 {
            stats.record_upload_sample(2, &current, upload_sample(5, true, i));
            let mut sample = upload_sample(90, true, i);
            sample.active_connections = 1;
            stats.record_upload_sample(2, &candidate, sample);
        }
        assert_eq!(stats.preferred_route(2), Some(current.clone()));
        for _ in 0..4 {
            stats.record_upload_sample(2, &candidate, upload_sample(100, true, 3));
        }
        assert_eq!(stats.preferred_route(2), Some(current));
    }

    #[tokio::test]
    async fn windows_tcp_statistics_work() {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let mut client = TcpStream::connect(listener.local_addr().unwrap())
            .await
            .unwrap();
        let (mut peer, _) = listener.accept().await.unwrap();
        configure_upstream(&client);
        let socket = client.as_raw_socket() as usize;
        let previous = tcp_info(socket).expect("TCP_INFO available on supported Windows");
        let payload = vec![0x5a; 1024 * 1024];
        let mut sink = vec![0; payload.len()];
        let (sent, received) = tokio::join!(client.write_all(&payload), peer.read_exact(&mut sink));
        sent.unwrap();
        received.unwrap();
        assert_eq!(sink, payload);
        let current = tcp_info(socket).unwrap();
        assert!(current.BytesOut.saturating_sub(previous.BytesOut) >= payload.len() as u64);
    }

    #[test]
    fn saved_routes_roundtrip_and_reload() {
        let mut preferred = HashMap::new();
        preferred.insert(2, Route::new("kws2.pclead.co.uk", None));
        preferred.insert(
            -4,
            Route::fronted(
                "kws4.web.telegram.org",
                Some(Ipv4Addr::new(149, 154, 170, 100)),
                "kws5.web.telegram.org",
            ),
        );
        let fronts = vec![Ipv4Addr::new(149, 154, 170, 100)];
        let mut ports = HashMap::new();
        ports.insert("kws2.pclead.co.uk".into(), 80);
        let text = encode_route_store(&preferred, &fronts, &ports);
        let (loaded, loaded_fronts, loaded_ports) = parse_route_store(&text);
        assert_eq!(loaded, preferred);
        assert_eq!(loaded_fronts, fronts);
        assert_eq!(loaded_ports, ports);

        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("routes");
        write_route_store(&path, &preferred, &fronts, &ports).unwrap();
        let stats = Stats::default();
        stats.load_routes(path.clone());
        assert_eq!(stats.preferred.lock().unwrap().get(&2), preferred.get(&2));
        assert_eq!(stats.known_fronts(), fronts);
        assert_eq!(stats.known_cf_base().as_deref(), Some("pclead.co.uk"));
        assert_eq!(
            cf_ports().lock().unwrap().get("kws2.pclead.co.uk"),
            Some(&80)
        );
        stats.route_failed(2, preferred.get(&2).unwrap());
        let stats = Stats::default();
        stats.load_routes(path.clone());
        assert!(stats.preferred.lock().unwrap().get(&2).is_none());
        assert!(stats.preferred.lock().unwrap().get(&-4).is_some());
        stats.clear_saved_routes(&path).unwrap();
        assert!(stats.preferred.lock().unwrap().is_empty());
        assert!(!path.exists());
        let stats = Stats::default();
        stats.load_routes(path);
        assert!(stats.preferred.lock().unwrap().is_empty());
    }

    #[tokio::test]
    async fn candidate_routes_try_saved_path_first() {
        let saved = Route::new("kws2.pclead.co.uk", None);
        let routes = candidate_routes(2, Some(saved.clone()), &[], Some("pclead.co.uk")).await;
        assert_eq!(routes.first(), Some(&saved));
    }

    #[test]
    fn saved_cloudflare_port_is_tried_before_alternative() {
        assert_eq!(cf_port_order(Some(80)), [80, 443]);
        assert_eq!(cf_port_order(Some(443)), [443, 80]);
        assert_eq!(cf_port_order(None), [443, 80]);
    }

    #[test]
    fn confirmed_media_route_is_specific_to_its_signed_dc() {
        let stats = Stats::default();
        let route = Route::new("kws2.pclead.co.uk", None);
        stats.route_succeeded(2, &route);
        assert!(!stats.confirmed_route(-2, &route));
        stats.route_succeeded(-2, &route);
        assert!(stats.confirmed_route(-2, &route));
    }

    #[test]
    fn confirmed_route_stays_until_it_fails() {
        let stats = Stats::default();
        let saved = Route::new("kws2.offshor.co.uk", None);
        let other = Route::new("kws2.pclead.co.uk", None);
        stats.route_succeeded(2, &saved);
        stats.route_succeeded(2, &other);
        assert_eq!(stats.preferred.lock().unwrap().get(&2), Some(&saved));
        let direct = Route::new("kws2.web.telegram.org", None);
        stats.route_succeeded(2, &direct);
        assert_eq!(stats.preferred.lock().unwrap().get(&2), Some(&saved));
        stats.route_failed(2, &saved);
        stats.route_succeeded(2, &other);
        assert_eq!(stats.preferred.lock().unwrap().get(&2), Some(&other));
        assert_eq!(stats.preferred_route(-2), Some(other));
    }

    #[test]
    fn route_backoff_increases_and_clears_after_real_response() {
        let stats = Stats::default();
        let route = Route::new("test", None);
        stats.route_succeeded(2, &route);
        stats.route_failed(2, &route);
        assert!(stats.preferred.lock().unwrap().get(&2).is_none());
        let first = stats.routes.lock().unwrap()[&route];
        stats.route_failed(2, &route);
        let second = stats.routes.lock().unwrap()[&route];
        assert_eq!(second.0, 2);
        assert!(second.1 > first.1);
        stats.route_succeeded(2, &route);
        assert!(!stats.routes.lock().unwrap().contains_key(&route));
    }

    #[tokio::test]
    async fn client_closing_before_reply_is_a_normal_disconnect() {
        let secret = [42; 16];
        let mut header = [7; 64];
        header[56..60].copy_from_slice(&[0xdd; 4]);
        header[60..62].copy_from_slice(&2i16.to_le_bytes());
        let mut outgoing = client_cipher(&header[8..56], &secret);
        let mut encrypted = header;
        outgoing.apply_keystream(&mut encrypted);
        header[56..].copy_from_slice(&encrypted[56..]);
        let tunnel = Tunnel::new(header, &secret).unwrap();
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let mut client = TcpStream::connect(listener.local_addr().unwrap())
            .await
            .unwrap();
        let (mut local, _) = listener.accept().await.unwrap();

        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let address = listener.local_addr().unwrap();
        let (mut ws, mut server) = tokio::join!(
            async {
                let stream = TcpStream::connect(address).await.unwrap();
                tokio_tungstenite::client_async(
                    "ws://localhost/apiws",
                    MaybeTlsStream::Plain(stream),
                )
                .await
                .unwrap()
                .0
            },
            async {
                let (socket, _) = listener.accept().await.unwrap();
                tokio_tungstenite::accept_async(socket).await.unwrap()
            }
        );
        ws.send(Message::Binary(tunnel.init.to_vec().into()))
            .await
            .unwrap();
        let stats = Stats::default();
        let route = Route::new("localhost", None);
        let committed = AtomicBool::new(false);
        let client_probe = async {
            assert!(matches!(
                server.next().await.unwrap().unwrap(),
                Message::Binary(_)
            ));
            let mut packet = vec![4, 0, 0, 0, 1, 2, 3, 4];
            outgoing.apply_keystream(&mut packet);
            client.write_all(&packet).await.unwrap();
            assert!(matches!(
                server.next().await.unwrap().unwrap(),
                Message::Binary(_)
            ));
            client.shutdown().await.unwrap();
            // The upstream is still open; only the application closed the TCP stream.
        };
        let (_, result) = timeout(Duration::from_secs(3), async {
            tokio::join!(
                client_probe,
                bridge_ws(&mut local, ws, tunnel, &stats, &route, &committed)
            )
        })
        .await
        .unwrap();
        assert_eq!(result, Ok(()));
        assert!(committed.load(Ordering::Relaxed));
        assert!(stats.routes.lock().unwrap().is_empty());
    }

    #[tokio::test]
    async fn early_upstream_close_leaves_client_socket_reusable() {
        let secret = [42; 16];
        let mut header = [7; 64];
        header[56..60].copy_from_slice(&[0xdd; 4]);
        header[60..62].copy_from_slice(&2i16.to_le_bytes());
        let mut outgoing = client_cipher(&header[8..56], &secret);
        let mut encrypted = header;
        outgoing.apply_keystream(&mut encrypted);
        header[56..].copy_from_slice(&encrypted[56..]);
        let tunnel = Tunnel::new(header, &secret).unwrap();
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let mut client = TcpStream::connect(listener.local_addr().unwrap())
            .await
            .unwrap();
        let (mut local, _) = listener.accept().await.unwrap();

        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let address = listener.local_addr().unwrap();
        let (ws, mut server) = tokio::join!(
            async {
                let stream = TcpStream::connect(address).await.unwrap();
                tokio_tungstenite::client_async(
                    "ws://localhost/apiws",
                    MaybeTlsStream::Plain(stream),
                )
                .await
                .unwrap()
                .0
            },
            async {
                let (socket, _) = listener.accept().await.unwrap();
                tokio_tungstenite::accept_async(socket).await.unwrap()
            }
        );
        server.close(None).await.unwrap();
        let stats = Stats::default();
        let route = Route::new("localhost", None);
        let committed = AtomicBool::new(false);
        let result = timeout(
            Duration::from_secs(3),
            bridge_ws(&mut local, ws, tunnel, &stats, &route, &committed),
        )
        .await
        .unwrap();
        assert!(result.is_err());
        assert!(!committed.load(Ordering::Relaxed));
        client.write_all(b"still connected").await.unwrap();
        let mut buffer = [0; 15];
        local.read_exact(&mut buffer).await.unwrap();
        assert_eq!(&buffer, b"still connected");
    }

    fn client_cipher(material: &[u8], secret: &[u8; 16]) -> Cipher {
        let mut digest = Sha256::new();
        digest.update(&material[..32]);
        digest.update(secret);
        let key: [u8; 32] = digest.finalize().into();
        Cipher::new(&key.into(), material[32..].into())
    }
    #[tokio::test]
    async fn large_bidirectional_transfer() {
        const PACKETS: usize = 32;
        const PAYLOAD: usize = 256 * 1024;
        let secret = [42; 16];
        let mut header = [7; 64];
        header[56..60].copy_from_slice(&[0xdd; 4]);
        header[60..62].copy_from_slice(&2i16.to_le_bytes());
        let mut client_out = client_cipher(&header[8..56], &secret);
        let mut reversed = header[8..56].to_vec();
        reversed.reverse();
        let mut client_in = client_cipher(&reversed, &secret);
        let mut encrypted = header;
        client_out.apply_keystream(&mut encrypted);
        header[56..].copy_from_slice(&encrypted[56..]);
        let tunnel = Tunnel::new(header, &secret).unwrap();

        let local_listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let client = TcpStream::connect(local_listener.local_addr().unwrap())
            .await
            .unwrap();
        let (mut local, _) = local_listener.accept().await.unwrap();
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let address = listener.local_addr().unwrap();
        let connector = async {
            let stream = TcpStream::connect(address).await.unwrap();
            tokio_tungstenite::client_async("ws://localhost/apiws", MaybeTlsStream::Plain(stream))
                .await
                .unwrap()
                .0
        };
        let acceptor = async {
            let (socket, _) = listener.accept().await.unwrap();
            tokio_tungstenite::accept_async(socket).await.unwrap()
        };
        let (mut ws, mut server) = tokio::join!(connector, acceptor);
        ws.send(Message::Binary(tunnel.init.to_vec().into()))
            .await
            .unwrap();
        let stats = Stats::default();
        let route = Route::new("localhost", None);
        let transfer = async {
            let (mut client_read, mut client_write) = client.into_split();
            let send = async {
                for _ in 0..PACKETS {
                    let mut packet = Vec::with_capacity(PAYLOAD + 4);
                    packet.extend_from_slice(&(PAYLOAD as u32).to_le_bytes());
                    packet.resize(PAYLOAD + 4, 0x5a);
                    client_out.apply_keystream(&mut packet);
                    client_write.write_all(&packet).await.unwrap();
                }
            };
            let receive = async {
                let mut packet = vec![0; PAYLOAD];
                for _ in 0..PACKETS {
                    client_read.read_exact(&mut packet).await.unwrap();
                    client_in.apply_keystream(&mut packet);
                    assert!(packet.iter().all(|v| *v == 0x6b));
                }
            };
            tokio::join!(send, receive);
        };
        let echo_server = async {
            let init = match server.next().await.unwrap().unwrap() {
                Message::Binary(init) => init,
                _ => panic!("missing MTProto init"),
            };
            let mut from_client = Cipher::new(init[8..40].into(), init[40..56].into());
            let mut discarded = [0; 64];
            from_client.apply_keystream(&mut discarded);
            let mut reversed = init[8..56].to_vec();
            reversed.reverse();
            let mut to_client = Cipher::new(reversed[..32].into(), reversed[32..].into());
            let (mut sink, mut stream) = server.split();
            let send = async {
                for _ in 0..PACKETS {
                    let mut packet = vec![0x6b; PAYLOAD];
                    to_client.apply_keystream(&mut packet);
                    sink.send(Message::Binary(packet.into())).await.unwrap();
                }
            };
            let receive = async {
                for _ in 0..PACKETS {
                    let packet = match stream.next().await.unwrap().unwrap() {
                        Message::Binary(packet) => packet,
                        _ => panic!("unexpected frame"),
                    };
                    let mut packet = packet.to_vec();
                    from_client.apply_keystream(&mut packet);
                    assert_eq!(&packet[..4], &(PAYLOAD as u32).to_le_bytes());
                    assert!(packet[4..].iter().all(|v| *v == 0x5a));
                }
            };
            tokio::join!(send, receive);
        };
        let begin = tokio::time::Instant::now();
        timeout(Duration::from_secs(30), async {
            let checked = async {
                tokio::join!(transfer, echo_server);
            };
            let committed = AtomicBool::new(false);
            let (_, outcome) = tokio::join!(
                checked,
                bridge_ws(&mut local, ws, tunnel, &stats, &route, &committed)
            );
            println!("Bridge termination after both transfers: {outcome:?}");
        })
        .await
        .unwrap();
        println!(
            "8 MiB each direction, full duplex verification: {:?}",
            begin.elapsed()
        );
    }

    #[tokio::test]
    #[ignore = "requires direct Telegram connectivity"]
    async fn live_mtproto_roundtrip() {
        let secret = [42; 16];
        let (stop, rx) = watch::channel(false);
        let (ready, port) = std::sync::mpsc::channel();
        let stats = Arc::new(Stats::default());
        let task = tokio::spawn(run(
            0,
            secret,
            rx,
            stats.clone(),
            ready,
            std::env::temp_dir(),
        ));
        let port = tokio::task::spawn_blocking(move || port.recv_timeout(CONNECT))
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        for dc in [2i16, 2, 1, 3, 4, 5, -2] {
            let mut socket = TcpStream::connect((Ipv4Addr::LOCALHOST, port))
                .await
                .unwrap();
            let mut header = [0; 64];
            OsRng.fill_bytes(&mut header);
            header[56..60].copy_from_slice(&[0xdd; 4]);
            header[60..62].copy_from_slice(&dc.to_le_bytes());
            let mut outgoing = client_cipher(&header[8..56], &secret);
            let mut reversed = header[8..56].to_vec();
            reversed.reverse();
            let mut incoming = client_cipher(&reversed, &secret);
            let mut encrypted = header;
            outgoing.apply_keystream(&mut encrypted);
            header[56..].copy_from_slice(&encrypted[56..]);
            socket.write_all(&header).await.unwrap();
            let mut nonce = [0; 16];
            OsRng.fill_bytes(&mut nonce);
            let timestamp = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_secs()
                << 32;
            let mut packet = Vec::new();
            packet.extend_from_slice(&40u32.to_le_bytes());
            packet.extend_from_slice(&[0; 8]);
            packet.extend_from_slice(&timestamp.to_le_bytes());
            packet.extend_from_slice(&20u32.to_le_bytes());
            packet.extend_from_slice(&0xbe7e8ef1u32.to_le_bytes());
            packet.extend_from_slice(&nonce);
            outgoing.apply_keystream(&mut packet);
            socket.write_all(&packet).await.unwrap();
            let mut length = [0; 4];
            timeout(Duration::from_secs(20), socket.read_exact(&mut length))
                .await
                .unwrap()
                .unwrap();
            incoming.apply_keystream(&mut length);
            let n = (u32::from_le_bytes(length) & 0x7fffffff) as usize;
            assert!((40..4096).contains(&n), "{n}");
            let mut reply = vec![0; n];
            timeout(IO, socket.read_exact(&mut reply))
                .await
                .unwrap()
                .unwrap();
            incoming.apply_keystream(&mut reply);
            assert_eq!(&reply[20..24], &0x05162463u32.to_le_bytes());
            assert_eq!(&reply[24..40], &nonce);
            println!("DC{dc}: MTProto resPQ received through the same local proxy listener");
            drop(socket);
        }
        let _ = stop.send(true);
        task.await.unwrap();
        println!("{:?}", stats.logs.lock().unwrap());
    }

    #[tokio::test]
    #[ignore = "requires direct Telegram connectivity"]
    async fn live_dc2_via_dc5_front() {
        let mut ws = websocket_route(&Route::fronted(
            "kws2.web.telegram.org",
            None,
            "kws5.web.telegram.org",
        ))
        .await
        .expect("DC2 address should accept kws2 Host with kws5 SNI");
        let secret = [42; 16];
        let mut header = [7; 64];
        header[56..60].copy_from_slice(&[0xdd; 4]);
        header[60..62].copy_from_slice(&2i16.to_le_bytes());
        let mut outgoing = client_cipher(&header[8..56], &secret);
        let mut encrypted = header;
        outgoing.apply_keystream(&mut encrypted);
        header[56..].copy_from_slice(&encrypted[56..]);
        let tunnel = Tunnel::new(header, &secret).unwrap();
        ws.send(Message::Binary(tunnel.init.to_vec().into()))
            .await
            .unwrap();
        let mut nonce = [0; 16];
        OsRng.fill_bytes(&mut nonce);
        let timestamp = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs()
            << 32;
        let mut packet = Vec::new();
        packet.extend_from_slice(&40u32.to_le_bytes());
        packet.extend_from_slice(&[0; 8]);
        packet.extend_from_slice(&timestamp.to_le_bytes());
        packet.extend_from_slice(&20u32.to_le_bytes());
        packet.extend_from_slice(&0xbe7e8ef1u32.to_le_bytes());
        packet.extend_from_slice(&nonce);
        let mut relay = tunnel.to_server;
        relay.apply_keystream(&mut packet);
        ws.send(Message::Binary(packet.into())).await.unwrap();
        let reply = timeout(Duration::from_secs(10), ws.next())
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        let Message::Binary(data) = reply else {
            panic!("expected binary MTProto reply");
        };
        let mut data = data.to_vec();
        let mut from_server = tunnel.from_server;
        from_server.apply_keystream(&mut data);
        assert!(data.len() > 24, "{}", data.len());
        println!(
            "DC2 MTProto reply via 149.154.170.100: {} bytes",
            data.len()
        );
    }

    #[tokio::test]
    #[ignore = "requires direct Telegram connectivity"]
    async fn live_dc2_via_cloudflare_front() {
        let mut ws = websocket_route(&Route::new("kws2.pclead.co.uk", None))
            .await
            .expect("Cloudflare front should accept DC2 websocket");
        let secret = [42; 16];
        let mut header = [7; 64];
        header[56..60].copy_from_slice(&[0xdd; 4]);
        header[60..62].copy_from_slice(&2i16.to_le_bytes());
        let mut outgoing = client_cipher(&header[8..56], &secret);
        let mut encrypted = header;
        outgoing.apply_keystream(&mut encrypted);
        header[56..].copy_from_slice(&encrypted[56..]);
        let tunnel = Tunnel::new(header, &secret).unwrap();
        ws.send(Message::Binary(tunnel.init.to_vec().into()))
            .await
            .unwrap();
        let mut nonce = [0; 16];
        OsRng.fill_bytes(&mut nonce);
        let timestamp = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs()
            << 32;
        let mut packet = Vec::new();
        packet.extend_from_slice(&40u32.to_le_bytes());
        packet.extend_from_slice(&[0; 8]);
        packet.extend_from_slice(&timestamp.to_le_bytes());
        packet.extend_from_slice(&20u32.to_le_bytes());
        packet.extend_from_slice(&0xbe7e8ef1u32.to_le_bytes());
        packet.extend_from_slice(&nonce);
        let mut relay = tunnel.to_server;
        relay.apply_keystream(&mut packet);
        ws.send(Message::Binary(packet.into())).await.unwrap();
        let reply = timeout(Duration::from_secs(10), ws.next())
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        let Message::Binary(data) = reply else {
            panic!("expected binary MTProto reply");
        };
        let mut data = data.to_vec();
        let mut from_server = tunnel.from_server;
        from_server.apply_keystream(&mut data);
        assert!(data.len() > 24, "{}", data.len());
        println!("DC2 MTProto reply via Cloudflare: {} bytes", data.len());
    }
}
