//! Explicitly gated test observer. No wire, policy, fixture or cleanup authority.
//! Loss/failure invalidates telemetry; read/queue failures do not release/stop jobs.
use hearthrun_launcher::cgroup::JobGroup;
use rustix::time::{clock_gettime, ClockId};
use serde::Serialize;
use serde_json::{json, Value};
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{mpsc, Arc, OnceLock};
use std::thread::{self, JoinHandle};
use std::time::Duration;

const MAX_EVENTS: u64 = 512;
const MAX_BYTES: usize = 1024 * 1024;
static STATE: OnceLock<Arc<State>> = OnceLock::new();

struct State {
    sender: mpsc::SyncSender<Event>,
    attempted: AtomicU64,
    lost: AtomicU64,
    stopping: AtomicBool,
    complete: AtomicBool,
}

#[derive(Serialize)]
struct Event {
    kind: &'static str,
    ordinal: u64,
    job_id: String,
    begin_ns: u64,
    end_ns: u64,
    ok: bool,
    resources: Option<Value>,
    exit_raw: Option<i32>,
    error: Option<String>,
}

pub(crate) fn clock() -> u64 {
    let time = clock_gettime(ClockId::Monotonic);
    u64::try_from(time.tv_sec)
        .expect("negative CLOCK_MONOTONIC")
        .checked_mul(1_000_000_000)
        .and_then(|secs| secs.checked_add(time.tv_nsec as u64))
        .expect("CLOCK_MONOTONIC outside evidence range")
}

fn emit(mut event: Event) {
    if let Some(state) = STATE.get() {
        event.ordinal = state.attempted.fetch_add(1, Ordering::Relaxed) + 1;
        if event.ordinal > MAX_EVENTS || state.sender.try_send(event).is_err() {
            state.lost.fetch_add(1, Ordering::Relaxed);
        }
    }
}

pub(crate) fn resources(kind: &'static str, job: &str, group: &JobGroup) {
    let begin = clock();
    let result = group.execution_counters();
    let end = clock();
    let (resources, error) = match result {
        Ok(row) => (
            Some(
                json!({"name":row.name,"device":row.device,"inode":row.inode,
            "cpu_usage_usec":row.cpu_usage_usec,"memory_peak_bytes":row.memory_peak_bytes}),
            ),
            None,
        ),
        Err(error) => (None, Some(error.to_string().chars().take(256).collect())),
    };
    emit(Event {
        kind,
        ordinal: 0,
        job_id: job.into(),
        begin_ns: begin,
        end_ns: end,
        ok: error.is_none(),
        resources,
        exit_raw: None,
        error,
    });
}

pub(crate) fn gate(job: &str, begin_ns: u64, end_ns: u64, ok: bool) {
    emit(Event {
        kind: "gate_send",
        ordinal: 0,
        job_id: job.into(),
        begin_ns,
        end_ns,
        ok,
        resources: None,
        exit_raw: None,
        error: if ok {
            None
        } else {
            Some("authenticated EXECUTE send failed".into())
        },
    });
}

#[cfg(not(feature = "guest-rusage-verification"))]
pub(crate) fn guest_exit(job: &str, exit_raw: i32) {
    let observed = clock();
    emit(Event {
        kind: "guest_exit",
        ordinal: 0,
        job_id: job.into(),
        begin_ns: observed,
        end_ns: observed,
        ok: true,
        resources: None,
        exit_raw: Some(exit_raw),
        error: None,
    });
}

/// Timestamp is the authenticated EXIT receive observation, not kernel exit.
/// The selected direct-child lifetime includes trusted pre-exec preparation
/// and descendants accounted by Linux wait4. RSS is a high-water value.
#[cfg(feature = "guest-rusage-verification")]
pub(crate) fn guest_exit_with_optional_rusage(
    job: &str,
    exit_raw: i32,
    observed: u64,
    metrics: Option<hearthrun_launcher::wire::guest_rusage::Metrics>,
) {
    let resources = metrics.map(|row| {
        json!({
            "accounting_scope":"selected_direct_child_lifetime_including_pre_exec_and_linux_descendant_accounting",
            "rss_semantics":"linux_wait4_ru_maxrss_high_water_not_live_tree_sum",
            "wait4_user_cpu_us":row.wait4_user_cpu_us,
            "wait4_system_cpu_us":row.wait4_system_cpu_us,
            "wait4_max_rss_bytes":row.wait4_max_rss_bytes
        })
    });
    emit(Event {
        kind: "guest_exit",
        ordinal: 0,
        job_id: job.into(),
        begin_ns: observed,
        end_ns: observed,
        ok: true,
        resources,
        exit_raw: Some(exit_raw),
        error: None,
    });
}

fn invalid(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, message)
}

fn bounded_text(path: &str) -> io::Result<String> {
    let mut bytes = Vec::new();
    File::open(path)?.take(129).read_to_end(&mut bytes)?;
    if bytes.is_empty() || bytes.len() > 128 {
        return Err(invalid("clock identity exceeds bound"));
    }
    String::from_utf8(bytes).map_err(|_| invalid("clock identity is not UTF-8"))
}

fn write_row(file: &mut File, bytes: &mut usize, value: &impl Serialize) -> io::Result<()> {
    let mut encoded = serde_json::to_vec(value)?;
    encoded.push(b'\n');
    if encoded.len() > 2048 || *bytes + encoded.len() > MAX_BYTES {
        return Err(invalid("test trace storage bound exceeded"));
    }
    file.write_all(&encoded)?;
    *bytes += encoded.len();
    Ok(())
}

/// Created before Server::bind, closed after ordinary socket/worker/job teardown.
pub struct Trace {
    state: Arc<State>,
    worker: Option<JoinHandle<io::Result<()>>>,
}

impl Trace {
    pub fn start() -> io::Result<Self> {
        if std::env::var("HEARTHRUN_EXECUTION_ENABLE").as_deref() != Ok("1") {
            return Err(invalid("explicit test telemetry enable is required"));
        }
        let run_id = std::env::var("HEARTHRUN_EXECUTION_RUN_ID")
            .map_err(|_| invalid("set test run identity"))?;
        let shard = std::env::var("HEARTHRUN_EXECUTION_SHARD")
            .map_err(|_| invalid("set test shard identity"))?;
        if run_id.len() != 32
            || !run_id
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
            || shard.len() != 10
            || !shard.starts_with("shard-")
            || !shard[6..].bytes().all(|b| b.is_ascii_digit())
        {
            return Err(invalid("invalid test trace identity"));
        }
        let path = PathBuf::from(
            std::env::var_os("HEARTHRUN_EXECUTION_TRACE")
                .ok_or_else(|| invalid("set test trace path"))?,
        );
        let parent = path
            .parent()
            .ok_or_else(|| invalid("missing trace parent"))?;
        if !path.is_absolute()
            || path
                .file_name()
                .is_none_or(|name| name != "execution-telemetry.jsonl")
            || parent.canonicalize()? != parent
        {
            return Err(invalid("trace path must be a new exact private leaf"));
        }
        let metadata = fs::metadata(parent)?;
        if !metadata.is_dir()
            || metadata.uid() != rustix::process::geteuid().as_raw()
            || metadata.permissions().mode() & 0o077 != 0
        {
            return Err(invalid("trace parent must be owner-only"));
        }
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
            .open(path)?;
        if file.metadata()?.permissions().mode() & 0o777 != 0o600 {
            return Err(invalid("trace leaf must be owner0600"));
        }
        let boot_id = bounded_text("/proc/sys/kernel/random/boot_id")?;
        let time_namespace = fs::read_link("/proc/self/ns/time")?
            .to_string_lossy()
            .into_owned();
        if time_namespace.is_empty() || time_namespace.len() > 128 {
            return Err(invalid("invalid time namespace identity"));
        }
        let mut bytes = 0;
        #[cfg(not(feature = "guest-rusage-verification"))]
        let population = "B-02-execution-observer-v1";
        #[cfg(feature = "guest-rusage-verification")]
        let population = "B-02-guest-rusage-observer-v1";
        write_row(
            &mut file,
            &mut bytes,
            &json!({"kind":"header", "version":1,
            "run_id":run_id, "shard":shard, "population":population, "pid":std::process::id(), "clock":"CLOCK_MONOTONIC",
            "boot_id":boot_id, "time_namespace":time_namespace}),
        )?;
        let (sender, receiver) = mpsc::sync_channel(MAX_EVENTS as usize);
        let state = Arc::new(State {
            sender,
            attempted: AtomicU64::new(0),
            lost: AtomicU64::new(0),
            stopping: AtomicBool::new(false),
            complete: AtomicBool::new(false),
        });
        STATE
            .set(Arc::clone(&state))
            .map_err(|_| invalid("only one trace session per process"))?;
        let shared = Arc::clone(&state);
        let worker = thread::Builder::new().name("hearthrun-test-trace".into()).stack_size(128 * 1024).spawn(move || {
            let mut events = 0_u64;
            loop {
                match receiver.recv_timeout(Duration::from_millis(20)) {
                    Ok(event) => {
                        if events == MAX_EVENTS {
                            shared.lost.fetch_add(1, Ordering::Relaxed);
                        } else {
                            write_row(&mut file, &mut bytes, &event)?;
                            events += 1;
                        }
                    }
                    Err(mpsc::RecvTimeoutError::Timeout) if !shared.stopping.load(Ordering::Acquire) => continue,
                    Err(_) => break,
                }
            }
            write_row(&mut file, &mut bytes, &json!({"kind":"footer",
                "complete":shared.complete.load(Ordering::Acquire), "events":events,
                "attempted":shared.attempted.load(Ordering::Relaxed), "lost":shared.lost.load(Ordering::Relaxed)}))?;
            file.sync_all()
        })?;
        Ok(Self {
            state,
            worker: Some(worker),
        })
    }

    pub fn finish(mut self, complete: bool) -> io::Result<()> {
        self.state.complete.store(complete, Ordering::Release);
        self.state.stopping.store(true, Ordering::Release);
        self.worker
            .take()
            .expect("one trace collector")
            .join()
            .map_err(|_| io::Error::other("test trace collector panicked"))??;
        if self.state.lost.load(Ordering::Relaxed) != 0 {
            return Err(io::Error::other("test trace lost observations"));
        }
        Ok(())
    }
}

impl Drop for Trace {
    fn drop(&mut self) {
        // Early returns cannot produce a complete=true trace. No blocking work
        // or implicit runtime cleanup in Drop; the outer harness owns teardown.
        self.state.stopping.store(true, Ordering::Release);
    }
}
