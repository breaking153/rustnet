//! Resolver calls and DNS socket observations have different provenance.
//! Neither a hostname nor an address is sufficient to assign a connection PID.
use super::{App, DnsTraceMode};
use crate::network::{
    parser::ParsedPacket,
    time_window::TimeWindow,
    tracker::ConnectionTracker,
    types::{ApplicationProtocol, ConnectionKey, MatchQuality},
};
use log::{debug, info, warn};
use std::collections::VecDeque;
use std::sync::Mutex;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

impl DnsTraceMode {
    // Do not silently expand a restricted capture into system-wide tracing.
    #[cfg(any(test, target_os = "linux"))]
    pub(crate) fn for_capture(self, dpi: bool, filtered: bool, output_filter: bool) -> Self {
        match self {
            Self::Auto if !dpi || output_filter => Self::Off,
            Self::Auto if filtered => Self::Socket,
            mode => mode,
        }
    }

    #[cfg(target_os = "linux")]
    pub(crate) fn probe_candidate(self) -> anyhow::Result<std::path::PathBuf> {
        #[cfg(feature = "ebpf")]
        return rustnet_host::ResolverProbe::candidate(self == Self::Auto);
        #[cfg(not(feature = "ebpf"))]
        anyhow::bail!("built without the ebpf feature")
    }
}

const HISTORY: usize = 128;
const PENDING: usize = 1024;
// Give a newly opened socket a chance to appear in the next procfs refresh.
const RETRY: Duration = super::enrichment::PROCESS_REFRESH.saturating_add(Duration::from_secs(1));

#[derive(Clone, Debug, serde::Serialize)]
pub(crate) struct DnsEvent {
    pub timestamp_ms: u64,
    pub pid: Option<u32>,
    pub process: String,
    pub hostname: String,
    pub source: &'static str,
    pub latency_ns: Option<u64>,
    pub match_quality: Option<&'static str>,
}

fn millis(time: SystemTime) -> u64 {
    time.duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64
}

fn printable(mut text: String) -> String {
    text.retain(|ch| !ch.is_control());
    text
}

struct Query {
    key: ConnectionKey,
    time: SystemTime,
    hostname: String,
}

#[derive(Default)]
struct History {
    events: VecDeque<DnsEvent>,
    cleared: Option<SystemTime>,
}

impl History {
    // Only collapse a socket observation if the same PID was inside a matching
    // libc call. An upstream resolver daemon remains a separate socket owner.
    fn covered(call: &DnsEvent, wire: &DnsEvent) -> bool {
        let Some(ns) = call.latency_ns else {
            return false;
        };
        wire.latency_ns.is_none()
            && call.pid.is_some()
            && call.pid == wire.pid
            && wire.timestamp_ms <= call.timestamp_ms
            && call.timestamp_ms - wire.timestamp_ms <= ns.div_ceil(1_000_000) + 1
            && call
                .hostname
                .trim_end_matches('.')
                .eq_ignore_ascii_case(wire.hostname.trim_end_matches('.'))
    }

    fn record(&mut self, mut event: DnsEvent) {
        if self
            .cleared
            .is_some_and(|cutoff| event.timestamp_ms < millis(cutoff))
        {
            return;
        }
        event.process = printable(event.process);
        event.hostname = printable(event.hostname);
        if event.latency_ns.is_some() {
            self.events.retain(|row| !Self::covered(&event, row));
        } else if self.events.iter().any(|row| Self::covered(row, &event)) {
            return;
        } else {
            debug!(
                "DNS PID fallback: no matching libc call, source={} pid={:?} quality={:?}",
                event.source, event.pid, event.match_quality
            );
        }
        let index = self
            .events
            .partition_point(|e| e.timestamp_ms > event.timestamp_ms);
        self.events.insert(index, event);
        self.events.truncate(HISTORY);
    }
}

#[derive(Default)]
pub(super) struct DnsTrace {
    pending: Mutex<VecDeque<Query>>,
    history: Mutex<History>,
}

impl DnsTrace {
    pub(super) fn clear(&self) {
        self.pending.lock().unwrap().clear();
        let mut history = self.history.lock().unwrap();
        history.events.clear();
        history.cleared = Some(SystemTime::now());
    }

    pub(super) fn observe_query(
        &self,
        parsed: &ParsedPacket,
        key: ConnectionKey,
        time: SystemTime,
    ) {
        if !parsed.is_outgoing || parsed.remote_addr.port() != 53 {
            return;
        }
        let Some(ApplicationProtocol::Dns(dns)) =
            parsed.dpi_result.as_ref().map(|dpi| &dpi.application)
        else {
            return;
        };
        let Some(hostname) = dns
            .query_name
            .as_ref()
            .filter(|name| !name.is_empty() && !dns.is_response)
        else {
            return;
        };
        let mut pending = self.pending.lock().unwrap();
        if pending.len() == PENDING {
            pending.pop_front();
            debug!("DNS socket fallback queue full, dropping oldest query");
        }
        pending.push_back(Query {
            key,
            time,
            hostname: hostname.clone(),
        });
    }

    // Never hold a history/queue lock while accessing connection shards.
    fn resolve_pending(&self, tracker: &ConnectionTracker, now: SystemTime, flush: bool) {
        let queries = std::mem::take(&mut *self.pending.lock().unwrap());
        let mut retry = VecDeque::new();
        for query in queries {
            let owner = tracker.connections().get(&query.key).and_then(|conn| {
                if conn.created_at > query.time {
                    return None;
                }
                let pid = conn.pid.filter(|pid| *pid != 0)?;
                Some((
                    pid,
                    conn.process_name.clone().unwrap_or_default(),
                    conn.attribution_quality,
                ))
            });
            if owner.is_none()
                && !flush
                && now.duration_since(query.time).unwrap_or_default() < RETRY
            {
                retry.push_back(query);
                continue;
            }
            self.history.lock().unwrap().record(query.fallback(owner));
        }
        if !retry.is_empty() {
            let mut pending = self.pending.lock().unwrap();
            let room = PENDING - pending.len();
            if retry.len() > room {
                debug!(
                    "DNS PID retries dropped due to queue limit: {}",
                    retry.len() - room
                );
                retry.drain(..retry.len() - room);
            }
            retry.append(&mut pending);
            *pending = retry;
        }
    }
}

impl Query {
    fn fallback(self, owner: Option<(u32, String, Option<MatchQuality>)>) -> DnsEvent {
        let (pid, process, quality) = match owner {
            Some((pid, name, quality)) => (Some(pid), name, quality),
            None => {
                debug!(
                    "DNS PID fallback exhausted: no valid socket or procfs PID for {:?}",
                    self.key
                );
                (None, String::new(), None)
            }
        };
        let source = match quality {
            _ if pid.is_none() => "unknown",
            Some(MatchQuality::ProcfsExact | MatchQuality::ProcfsRelaxed) => "procfs",
            Some(MatchQuality::StartupSnapshot) => "startup",
            _ => "socket",
        };
        DnsEvent {
            timestamp_ms: millis(self.time),
            pid,
            process,
            hostname: self.hostname,
            source,
            latency_ns: None,
            match_quality: quality.map(|q| q.as_token()),
        }
    }
}

impl App {
    pub(crate) fn dns_events(&self, window: TimeWindow, limit: usize) -> Option<Vec<DnsEvent>> {
        let trace = self.dns_trace.as_ref()?;
        let now = millis(SystemTime::now());
        let history = trace.history.lock().unwrap();
        Some(
            history
                .events
                .iter()
                .filter(|event| {
                    window.duration().is_none_or(|d| {
                        now.saturating_sub(event.timestamp_ms) <= d.as_millis() as u64
                    })
                })
                .take(limit)
                .cloned()
                .collect(),
        )
    }

    #[cfg(test)]
    pub(crate) fn seed_dns_call_for_test(&mut self) {
        let trace = self.dns_trace.get_or_insert_with(Default::default);
        trace.history.lock().unwrap().record(DnsEvent {
            timestamp_ms: millis(SystemTime::now()),
            pid: Some(773),
            process: "demo-app".to_owned(),
            hostname: "example.org".to_owned(),
            source: "uprobe",
            latency_ns: Some(2_500_000),
            match_quality: None,
        });
    }

    pub(super) fn prepare_dns_trace(&mut self) {
        let mode = self.config.dns_trace;
        if mode != DnsTraceMode::Off && !self.config.enable_dpi {
            debug!("DNS trace: DPI disabled, no captured DNS available for PID fallback");
        }
        if !matches!(mode, DnsTraceMode::Auto | DnsTraceMode::Uprobe) {
            debug!("DNS trace: selected {mode:?}, skipping libc probes");
            return;
        }
        debug!(
            "DNS trace {mode:?}: priority = libc caller, captured DNS socket owner, procfs, validated startup inventory"
        );
        #[cfg(all(target_os = "linux", feature = "ebpf"))]
        {
            let Some(trace) = self.dns_trace.clone() else {
                return;
            };
            let result = mode.probe_candidate().and_then(|path| {
                rustnet_host::ResolverProbe::attach(&path, move |call| {
                    trace.history.lock().unwrap().record(DnsEvent {
                        timestamp_ms: millis(call.completed),
                        pid: Some(call.pid),
                        process: call.process,
                        hostname: call.hostname,
                        source: "uprobe",
                        latency_ns: Some(call.elapsed.as_nanos() as u64),
                        match_quality: None,
                    });
                })
            });
            match result {
                Ok(probe) => {
                    self.resolver_probe = Some(Mutex::new(probe));
                    info!(
                        "DNS trace {mode:?}: selected libc uprobes, uncovered DNS uses socket attribution"
                    );
                    return;
                }
                Err(e) => debug!(
                    "DNS trace {mode:?}: uprobe unavailable ({e:#}), falling back to socket attribution"
                ),
            }
        }
        #[cfg(not(all(target_os = "linux", feature = "ebpf")))]
        debug!("DNS trace: Linux eBPF support not compiled, falling back to socket attribution");
        info!("DNS trace: selected captured DNS with socket PID and procfs fallback");
    }

    pub(super) fn start_dns_trace(&mut self) {
        let Some(trace) = self.dns_trace.clone() else {
            return;
        };
        let shutdown = self.runtime.shutdown_signal();
        let tracker = self.tracker.clone();
        #[cfg(all(target_os = "linux", feature = "ebpf"))]
        let mut probe = self.resolver_probe.take().map(|p| p.into_inner().unwrap());
        if let Err(e) = self.runtime.spawn_monitored("dns-trace", move || {
            loop {
                let stopping = shutdown.wait_timeout(Duration::from_millis(100));
                #[cfg(all(target_os = "linux", feature = "ebpf"))]
                if let Some(active) = &probe
                    && let Err(e) = active.poll()
                {
                    debug!("DNS trace: {e:#}, detaching uprobes and falling back to socket PID");
                    probe = None;
                }
                trace.resolve_pending(&tracker, SystemTime::now(), stopping);
                if stopping {
                    break;
                }
            }
        }) {
            warn!("DNS trace worker unavailable: {e}. Connection tracking remains active");
            self.dns_trace = None;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::network::{
        dpi::DpiResult,
        types::{DnsInfo, Protocol, ProtocolState},
    };

    #[test]
    fn auto_respects_capture_scope_and_explicit_selection() {
        use DnsTraceMode::*;
        assert_eq!(Auto.for_capture(true, false, false), Auto);
        assert_eq!(Auto.for_capture(true, true, false), Socket);
        assert_eq!(Auto.for_capture(false, false, false), Off);
        assert_eq!(Auto.for_capture(true, false, true), Off);
        assert_eq!(Uprobe.for_capture(false, true, false), Uprobe);
        assert_eq!(Off.for_capture(true, false, false), Off);
    }

    fn call() -> DnsEvent {
        DnsEvent {
            timestamp_ms: 100,
            pid: Some(42),
            process: "curl".into(),
            hostname: "example.org".into(),
            source: "uprobe",
            latency_ns: Some(5_000_000),
            match_quality: None,
        }
    }

    #[test]
    fn direct_call_wins_in_either_order_without_stealing_another_pid() {
        for direct_first in [true, false] {
            let mut h = History::default();
            let wire = DnsEvent {
                timestamp_ms: 97,
                hostname: "EXAMPLE.org.".into(),
                source: "socket",
                latency_ns: None,
                ..call()
            };
            if direct_first {
                h.record(call())
            }
            h.record(wire.clone());
            if !direct_first {
                h.record(call())
            }
            assert_eq!(h.events.len(), 1);
            assert_eq!(h.events[0].source, "uprobe");
            h.record(DnsEvent {
                pid: Some(7),
                ..wire.clone()
            });
            h.record(DnsEvent {
                timestamp_ms: 30,
                ..wire
            });
            assert_eq!(h.events.len(), 3);
        }
    }

    fn packet() -> ParsedPacket {
        let mut packet = ParsedPacket::new(
            Protocol::Udp,
            "192.0.2.2:51000".parse().unwrap(),
            "192.0.2.1:53".parse().unwrap(),
            ProtocolState::Udp,
            true,
            60,
            None,
            None,
        );
        packet.dpi_result = Some(DpiResult {
            application: ApplicationProtocol::Dns(DnsInfo {
                query_name: Some("example.org".to_string()),
                query_type: None,
                response_ips: vec![],
                is_response: false,
                txid: 1,
                rcode: None,
                nodata: None,
            }),
        });
        packet
    }

    #[test]
    fn retry_waits_for_enrichment_then_reports_socket_provenance() {
        let trace = DnsTrace::default();
        let tracker = ConnectionTracker::new();
        let packet = packet();
        let key = packet.connection_key();
        let now = SystemTime::now();
        tracker.ingest_at(&packet, now);
        trace.observe_query(&packet, key, now);
        trace.resolve_pending(&tracker, now, false);
        assert!(trace.history.lock().unwrap().events.is_empty());
        {
            let mut conn = tracker.connections().get_mut(&key).unwrap();
            conn.pid = Some(123);
            conn.process_name = Some("test\nservice".into());
            conn.attribution_quality = Some(MatchQuality::ProcfsExact);
        }
        trace.resolve_pending(&tracker, now + Duration::from_secs(1), false);
        let event = trace.history.lock().unwrap().events[0].clone();
        assert_eq!(event.pid, Some(123));
        assert_eq!(event.process, "testservice");
        assert_eq!(event.source, "procfs");
        assert_eq!(event.latency_ns, None);
        assert_eq!(
            serde_json::to_value(event).unwrap()["match_quality"],
            "procfs-exact"
        );
        trace.clear();
        assert!(trace.history.lock().unwrap().events.is_empty());
    }

    #[test]
    fn zero_pid_can_be_replaced_after_a_procfs_refresh() {
        let trace = DnsTrace::default();
        let tracker = ConnectionTracker::new();
        let packet = packet();
        let key = packet.connection_key();
        let now = SystemTime::now();
        tracker.ingest_at(&packet, now);
        tracker.connections().get_mut(&key).unwrap().pid = Some(0);
        trace.observe_query(&packet, key, now);
        trace.resolve_pending(
            &tracker,
            now + super::super::enrichment::PROCESS_REFRESH,
            false,
        );
        assert!(trace.history.lock().unwrap().events.is_empty());
        tracker.connections().get_mut(&key).unwrap().pid = Some(77);
        trace.resolve_pending(&tracker, now + RETRY, false);
        assert_eq!(trace.history.lock().unwrap().events[0].pid, Some(77));
    }

    #[test]
    fn exhausted_lookup_does_not_invent_caller_or_latency() {
        let trace = DnsTrace::default();
        let tracker = ConnectionTracker::new();
        let packet = packet();
        let key = packet.connection_key();
        let now = SystemTime::now();
        trace.observe_query(&packet, key, now);
        tracker.ingest_at(&packet, now + Duration::from_secs(1));
        tracker.connections().get_mut(&key).unwrap().pid = Some(888);
        trace.resolve_pending(&tracker, now + RETRY, false);
        let event = trace.history.lock().unwrap().events[0].clone();
        assert_eq!(
            (event.pid, event.source, event.latency_ns),
            (None, "unknown", None)
        );
    }

    #[test]
    fn history_keeps_latest_events_and_ignores_pre_clear_samples() {
        let mut h = History::default();
        for n in 0..HISTORY + 3 {
            h.record(DnsEvent {
                timestamp_ms: n as u64,
                ..call()
            });
        }
        assert_eq!(h.events.len(), HISTORY);
        assert_eq!(h.events.back().unwrap().timestamp_ms, 3);
        h.cleared = Some(SystemTime::now());
        h.events.clear();
        h.record(call());
        assert!(h.events.is_empty());
    }
}
