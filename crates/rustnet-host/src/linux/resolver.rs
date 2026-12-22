//! Independent libc resolution tracing. No socket maps or target kernel BTF.
use anyhow::{Context, Result, ensure};
use libbpf_rs::{Link, MapCore, Object, ObjectBuilder, PerfBuffer, PerfBufferBuilder, UprobeOpts};
use log::{debug, info};
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime};

/// A completed libc call, including failed lookups and cache hits.
#[derive(Debug)]
pub struct ResolverCall {
    pub pid: u32,
    pub process: String,
    pub hostname: String,
    pub elapsed: Duration,
    pub completed: SystemTime,
}

/// Own links through the worker's lifetime. Detach before freeing the reader.
pub struct ResolverProbe {
    _links: Vec<Link>,
    events: PerfBuffer<'static>,
    _object: Object,
}

fn mapped_libc(maps: &str) -> Option<PathBuf> {
    maps.lines().find_map(|line| {
        let path = Path::new(&line[line.find('/')?..]);
        let file = path.file_name()?.to_str()?;
        (file == "libc.so.6"
            || (file.ends_with(".so") && file.starts_with("libc-"))
            || (file.starts_with("ld-musl-") && file.ends_with(".so.1")))
        .then(|| path.to_owned())
    })
}

fn libc_path() -> Result<PathBuf> {
    if let Ok(maps) = std::fs::read_to_string("/proc/self/maps")
        && let Some(path) = mapped_libc(&maps)
        && path.is_file()
    {
        return Ok(path);
    }
    debug!("DNS uprobe: no mapped libc in /proc/self/maps, trying system library paths");
    let multiarch = match std::env::consts::ARCH {
        "aarch64" => "aarch64-linux-gnu",
        "arm" => "arm-linux-gnueabihf",
        _ => "x86_64-linux-gnu",
    };
    [
        format!("/lib/{multiarch}/libc.so.6"),
        format!("/usr/lib/{multiarch}/libc.so.6"),
        "/lib64/libc.so.6".into(),
        "/usr/lib64/libc.so.6".into(),
        "/usr/lib/libc.so.6".into(),
        "/lib/libc.so.6".into(),
        #[cfg(target_arch = "arm")]
        "/lib/ld-musl-armhf.so.1".into(),
        format!("/lib/ld-musl-{}.so.1", std::env::consts::ARCH),
    ]
    .into_iter()
    .map(PathBuf::from)
    .find(|path| path.is_file())
    .context("no supported libc found")
}

fn decode(bytes: &[u8]) -> Result<ResolverCall> {
    // PERF_SAMPLE_RAW can include four trailing alignment bytes after the
    // 296-byte resolver_call. Never interpret transport padding as host data.
    const SIZE: usize = 296;
    ensure!(
        bytes.len() == SIZE || bytes.len() == SIZE + 4,
        "invalid resolver record length {}",
        bytes.len()
    );
    let bytes = &bytes[..SIZE];
    let start = u64::from_ne_bytes(bytes[0..8].try_into()?);
    let end = u64::from_ne_bytes(bytes[8..16].try_into()?);
    let id = u64::from_ne_bytes(bytes[16..24].try_into()?);
    let pid = (id >> 32) as u32;
    ensure!(
        pid != 0 && end >= start,
        "invalid resolver PID or timestamp"
    );
    let hostname = super::ebpf::decode_comm(&bytes[40..]);
    ensure!(
        !hostname.is_empty() && bytes[SIZE - 1] == 0,
        "empty or truncated resolver name"
    );
    let comm = super::ebpf::decode_comm(&bytes[24..40]);
    // COMM is the calling thread's name. Prefer its group leader when readable.
    let process = if pid == id as u32 && !comm.is_empty() {
        comm
    } else {
        // A short-lived thread may have disappeared before the perf sample
        // was read. Avoid replacing its captured name with a recycled PID.
        let tid = id as u32;
        if Path::new(&format!("/proc/{pid}/task/{tid}")).is_dir() {
            crate::procfs::read_comm(pid).unwrap_or(comm)
        } else {
            comm
        }
    };
    let lag = super::ebpf::monotonic_time_ns()?.saturating_sub(end);
    let completed = SystemTime::now()
        .checked_sub(Duration::from_nanos(lag))
        .context("invalid resolver clock")?;
    Ok(ResolverCall {
        pid,
        process,
        hostname,
        elapsed: Duration::from_nanos(end - start),
        completed,
    })
}

impl ResolverProbe {
    /// Read-only candidate check for doctor and automatic startup selection.
    pub fn candidate(check_caps: bool) -> Result<PathBuf> {
        ensure!(
            matches!(std::env::consts::ARCH, "x86_64" | "aarch64" | "arm"),
            "unsupported register ABI"
        );
        if check_caps {
            let reason = super::ebpf::check_capabilities_detailed();
            ensure!(
                reason == crate::DegradationReason::None,
                "{}",
                reason.description()
            );
        }
        libc_path()
    }

    /// Prepare synchronously before dropping privileges. One missing symbol
    /// must not disable the other pairs. A half-attached pair is dropped.
    pub fn attach(
        path: &Path,
        mut on_call: impl FnMut(ResolverCall) + Send + 'static,
    ) -> Result<Self> {
        let object = ObjectBuilder::default()
            .name("dns_resolver")?
            .open_memory(include_bytes!(concat!(
                env!("OUT_DIR"),
                "/dns_resolver.bpf.o"
            )))?
            .load()
            .context("load resolver BPF object")?;
        let events = {
            let map = object
                .maps()
                .find(|m| m.name() == "events")
                .context("resolver perf map")?;
            PerfBufferBuilder::new(&map)
                .pages(16)
                .sample_cb(move |_, data| match decode(data) {
                    Ok(call) => on_call(call),
                    Err(e) => debug!("DNS uprobe: {e:#}, falling back to captured DNS socket ownership"),
                })
                .lost_cb(|cpu, count| debug!("DNS uprobe: CPU {cpu} lost {count} samples, using captured DNS where available"))
                .build().context("open resolver perf buffer")?
        };
        let mut links = Vec::new();
        for symbol in ["getaddrinfo", "gethostbyname", "gethostbyname2"] {
            let attach = |name: &str, retprobe: bool| -> Result<Link> {
                let program = object
                    .progs_mut()
                    .find(|p| p.name() == name)
                    .context("resolver program missing")?;
                program
                    .attach_uprobe_with_opts(
                        -1,
                        path,
                        0,
                        UprobeOpts {
                            func_name: Some(symbol.to_owned()),
                            retprobe,
                            ..Default::default()
                        },
                    )
                    .with_context(|| format!("attach {name} to {}:{symbol}", path.display()))
            };
            match attach("resolver_exit", true)
                .and_then(|exit| Ok([attach("resolver_enter", false)?, exit]))
            {
                Ok(pair) => {
                    debug!("DNS uprobe: attached {}:{symbol}", path.display());
                    links.extend(pair);
                }
                Err(e) => debug!("DNS uprobe: {e:#}, using socket fallback for uncovered calls"),
            }
        }
        ensure!(
            !links.is_empty(),
            "no resolver probe pairs attached to {}",
            path.display()
        );
        info!(
            "DNS uprobe: tracing {} resolver functions on {}",
            links.len() / 2,
            path.display()
        );
        Ok(Self {
            _links: links,
            events,
            _object: object,
        })
    }

    /// Drain ready samples without blocking the shutdown path.
    pub fn poll(&self) -> Result<()> {
        match self.events.poll(Duration::ZERO) {
            Err(e) if e.kind() == libbpf_rs::ErrorKind::Interrupted => Ok(()),
            result => result.context("poll resolver perf buffer"),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    #[ignore = "requires a dynamically linked Linux test binary, libc uprobes and BPF/perf permissions"]
    fn live_localhost_lookup_reports_current_process() {
        use std::net::ToSocketAddrs;
        let (tx, rx) = std::sync::mpsc::channel();
        let probe = ResolverProbe::attach(&ResolverProbe::candidate(true).unwrap(), move |call| {
            if call.pid == std::process::id() && call.hostname == "localhost" {
                let _ = tx.send(call);
            }
        })
        .unwrap();
        let _ = ("localhost", 80).to_socket_addrs().unwrap();
        probe.poll().unwrap();
        let call = rx
            .try_recv()
            .expect("getaddrinfo returned without a matching sample");
        assert!(!call.process.is_empty());
        assert!(call.elapsed > Duration::ZERO);
    }

    #[test]
    fn libc_detection_ignores_other_libraries() {
        for name in ["libc.so.6", "libc-2.31.so", "ld-musl-aarch64.so.1"] {
            let maps = format!("0 r-xp /lib/libcrypto.so.3\n1 r-xp /lib/{name}");
            assert_eq!(
                mapped_libc(&maps),
                Some(PathBuf::from(format!("/lib/{name}")))
            );
        }
        assert_eq!(mapped_libc("0 r-xp /lib/libc.so.6 (deleted)"), None);
    }

    #[test]
    fn resolver_record_uses_tgid_and_monotonic_delta() {
        let mut data = [0_u8; 296];
        assert!(decode(&data).is_err());
        data[0..8].copy_from_slice(&10_u64.to_ne_bytes());
        data[8..16].copy_from_slice(&110_u64.to_ne_bytes());
        data[16..24].copy_from_slice(&((42_u64 << 32) | 42).to_ne_bytes());
        data[24..28].copy_from_slice(b"curl");
        data[40..47].copy_from_slice(b"x.local");
        let call = decode(&data).unwrap();
        assert_eq!(
            (call.pid, call.process.as_str(), call.hostname.as_str()),
            (42, "curl", "x.local")
        );
        assert_eq!(call.elapsed, Duration::from_nanos(100));
        let mut padded = data.to_vec();
        padded.extend_from_slice(&[0xff; 4]);
        assert_eq!(decode(&padded).unwrap().hostname, "x.local");
        assert!(decode(&padded[..299]).is_err());
        assert!(decode(&data[..295]).is_err());
        data[8..16].fill(0);
        assert!(decode(&data).is_err());
    }
}
