//! Test-artifact-only wait4 accounting for the trusted PID namespace init.
//!
//! Compile the module only with `guest-rusage-verification`, on Linux
//! x86-64. Call after the existing exec observation, in namespace PID 1, with
//! the positive PID returned by its guest fork. This is a consuming wait, not
//! WNOWAIT: the caller must be the sole child reaper and must not auto-reap
//! SIGCHLD. It drains adopted children exactly as the ordinary init wait loop.
//!
//! These are kernel-reported direct-child-lifetime counters. They include
//! pre-exec guest preparation and any descendant accounting included by Linux
//! wait4. They do not isolate the approved executable, allocator, or wall time.
//! Linux ru_maxrss is a high-water value in KiB, not summed live job RSS.

use std::io;
use std::mem::MaybeUninit;

#[derive(Debug, Eq, PartialEq)]
pub(crate) struct GuestReaped {
    pub(crate) pid: libc::pid_t,
    /// Unmodified terminal wait status, compatible with the existing EXIT value.
    pub(crate) status: i32,
    pub(crate) wait4_user_cpu_us: u64,
    pub(crate) wait4_system_cpu_us: u64,
    pub(crate) wait4_max_rss_bytes: u64,
}

/// Collection of exact terminal status is independent of optional conversion.
/// A metrics error must not turn an authenticated ordinary EXIT into a fault.
pub(crate) struct CollectedGuest {
    pub(crate) status: i32,
    pub(crate) metrics: io::Result<GuestReaped>,
}

#[derive(Clone, Copy)]
struct RawCounters {
    user_seconds: i64,
    user_microseconds: i64,
    system_seconds: i64,
    system_microseconds: i64,
    max_rss_kib: i64,
}

enum WaitObservation {
    Child(libc::pid_t, i32, RawCounters),
    NoChildren,
}

fn invalid(detail: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, detail)
}

fn timeval_micros(seconds: i64, microseconds: i64) -> io::Result<u64> {
    let seconds = u64::try_from(seconds).map_err(|_| invalid("negative wait4 seconds"))?;
    let microseconds = u64::try_from(microseconds)
        .ok()
        .filter(|value| *value < 1_000_000)
        .ok_or_else(|| invalid("invalid wait4 microseconds"))?;
    seconds
        .checked_mul(1_000_000)
        .and_then(|value| value.checked_add(microseconds))
        .ok_or_else(|| invalid("wait4 CPU counter overflow"))
}

fn rss_bytes(kib: i64) -> io::Result<u64> {
    u64::try_from(kib)
        .ok()
        .and_then(|value| value.checked_mul(1024))
        .ok_or_else(|| invalid("invalid or overflowing wait4 RSS counter"))
}

/// The only FFI boundary: one blocking consuming wait for any init child.
fn wait_one() -> io::Result<WaitObservation> {
    let mut status: libc::c_int = 0;
    let mut usage = MaybeUninit::<libc::rusage>::uninit();
    // SAFETY: status and usage point to writable, aligned, live stack storage
    // of the exact libc types. -1 selects any child; options=0 blocks and reaps
    // terminal children, without WNOHANG/WNOWAIT or stop/continue requests.
    // Linux wait4 initializes both outputs on a positive result; assume_init
    // is restricted to that branch. On failure neither output is inspected.
    // No pointer escapes this single-threaded trusted init wrapper.
    unsafe {
        let child = libc::wait4(-1, &mut status, 0, usage.as_mut_ptr());
        if child > 0 {
            let usage = usage.assume_init();
            return Ok(WaitObservation::Child(
                child,
                status,
                RawCounters {
                    user_seconds: usage.ru_utime.tv_sec,
                    user_microseconds: usage.ru_utime.tv_usec,
                    system_seconds: usage.ru_stime.tv_sec,
                    system_microseconds: usage.ru_stime.tv_usec,
                    max_rss_kib: usage.ru_maxrss,
                },
            ));
        }
        if child == -1 {
            let error = io::Error::last_os_error();
            if error.raw_os_error() == Some(libc::ECHILD) {
                return Ok(WaitObservation::NoChildren);
            }
            return Err(error);
        }
    }
    Err(invalid("unexpected blocking wait4 result"))
}

/// Pure state machine. Invalid observations are recorded but never abort the
/// physical reap loop; conversions run only after the kernel reports ECHILD.
struct ReapState {
    expected: libc::pid_t,
    guest: Option<(i32, RawCounters)>,
    observation_error: Option<&'static str>,
}

impl ReapState {
    fn new(expected: libc::pid_t) -> io::Result<Self> {
        if expected <= 0 {
            return Err(invalid("expected guest PID must be positive"));
        }
        Ok(Self {
            expected,
            guest: None,
            observation_error: None,
        })
    }

    fn observe(&mut self, child: libc::pid_t, status: i32, counters: RawCounters) {
        if child <= 0 {
            self.observation_error = Some("nonpositive reaped child PID");
        } else if !libc::WIFEXITED(status) && !libc::WIFSIGNALED(status) {
            self.observation_error = Some("nonterminal blocking wait4 observation");
        } else if child == self.expected {
            if self.guest.is_some() {
                self.observation_error = Some("duplicate expected guest reap");
            } else {
                self.guest = Some((status, counters));
            }
        }
    }

    fn finish_collected(self) -> io::Result<CollectedGuest> {
        let (status, counters) = self.guest.ok_or_else(|| invalid("guest was not reaped"))?;
        let metrics = (|| {
            if let Some(detail) = self.observation_error {
                return Err(invalid(detail));
            }
            Ok(GuestReaped {
                pid: self.expected,
                status,
                wait4_user_cpu_us: timeval_micros(
                    counters.user_seconds,
                    counters.user_microseconds,
                )?,
                wait4_system_cpu_us: timeval_micros(
                    counters.system_seconds,
                    counters.system_microseconds,
                )?,
                wait4_max_rss_bytes: rss_bytes(counters.max_rss_kib)?,
            })
        })();
        Ok(CollectedGuest { status, metrics })
    }

    #[cfg(test)]
    fn finish(self) -> io::Result<GuestReaped> {
        self.finish_collected()?.metrics
    }
}

/// Drain all children before returning the exact terminal status and optional
/// checked counters. Observation/conversion errors suppress metrics only when
/// an actual selected terminal status is known. EINTR retries. Other syscall
/// errors preserve errno and follow the existing init-failure path.
pub(crate) fn reap_guest_and_adopted(expected_pid: libc::pid_t) -> io::Result<CollectedGuest> {
    let mut state = ReapState::new(expected_pid)?;
    loop {
        match wait_one() {
            Ok(WaitObservation::Child(child, status, counters)) => {
                state.observe(child, status, counters);
            }
            Ok(WaitObservation::NoChildren) => return state.finish_collected(),
            Err(error) if error.raw_os_error() == Some(libc::EINTR) => {}
            Err(error) => return Err(error),
        }
    }
}

#[cfg(test)]
#[path = "guest_rusage_tests.rs"]
mod tests;
