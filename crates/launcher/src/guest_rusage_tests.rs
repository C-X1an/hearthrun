use super::*;

#[test]
fn timeval_is_checked_and_keeps_microsecond_precision() {
    assert_eq!(timeval_micros(12, 345_678).unwrap(), 12_345_678);
    assert_eq!(timeval_micros(0, 0).unwrap(), 0);
    for (seconds, micros) in [(-1, 0), (0, -1), (0, 1_000_000), (i64::MAX, 0)] {
        assert!(timeval_micros(seconds, micros).is_err());
    }
    let seconds = (u64::MAX / 1_000_000) as i64;
    let remainder = (u64::MAX % 1_000_000) as i64;
    assert_eq!(timeval_micros(seconds, remainder).unwrap(), u64::MAX);
    assert!(timeval_micros(seconds, remainder + 1).is_err());
}

#[test]
fn rss_converts_linux_kib_without_saturating() {
    assert_eq!(rss_bytes(0).unwrap(), 0);
    assert_eq!(rss_bytes(17).unwrap(), 17_408);
    assert!(rss_bytes(-1).is_err());
    let limit = (u64::MAX / 1024) as i64;
    assert_eq!(rss_bytes(limit).unwrap(), (limit as u64) * 1024);
    assert!(rss_bytes(limit + 1).is_err());
}

#[test]
fn expected_pid_must_be_positive() {
    for pid in [i32::MIN, -1, 0] {
        assert!(ReapState::new(pid).is_err());
    }
    assert!(ReapState::new(2).is_ok());
}

#[test]
fn adopted_children_do_not_replace_the_expected_child() {
    let mut state = ReapState::new(2).unwrap();
    state.observe(3, 0, counters(-1));
    state.observe(2, 7 << 8, counters(8));
    state.observe(4, libc::SIGKILL, counters(99));
    let guest = state.finish().unwrap();
    assert_eq!(guest.pid, 2);
    assert_eq!(guest.status, 7 << 8);
    assert_eq!(guest.wait4_user_cpu_us, 1_000_002);
    assert_eq!(guest.wait4_system_cpu_us, 3_000_004);
    assert_eq!(guest.wait4_max_rss_bytes, 8192);
}

#[test]
fn signalled_expected_child_keeps_raw_terminal_status() {
    let mut state = ReapState::new(2).unwrap();
    state.observe(2, libc::SIGKILL, counters(0));
    assert_eq!(state.finish().unwrap().status, libc::SIGKILL);
}

#[test]
fn absent_duplicate_and_nonterminal_observations_fail_closed() {
    assert!(ReapState::new(2).unwrap().finish().is_err());
    let mut duplicate = ReapState::new(2).unwrap();
    duplicate.observe(2, 0, counters(0));
    duplicate.observe(2, 0, counters(0));
    assert!(duplicate.finish().is_err());
    let mut stopped = ReapState::new(2).unwrap();
    stopped.observe(2, (libc::SIGSTOP << 8) | 0x7f, counters(0));
    stopped.observe(2, 0, counters(0));
    assert!(stopped.finish().is_err());
    let mut invalid_pid = ReapState::new(2).unwrap();
    invalid_pid.observe(0, 0, counters(0));
    invalid_pid.observe(2, 0, counters(0));
    assert!(invalid_pid.finish().is_err());
}

#[test]
fn counter_validation_is_deferred_until_drain_completion() {
    let mut state = ReapState::new(2).unwrap();
    state.observe(2, 0, counters(-1));
    // Receiving this adopted child remains possible after an invalid metric.
    state.observe(3, 0, counters(0));
    assert!(state.finish().is_err());
}

fn counters(rss_kib: i64) -> RawCounters {
    RawCounters {
        user_seconds: 1,
        user_microseconds: 2,
        system_seconds: 3,
        system_microseconds: 4,
        max_rss_kib: rss_kib,
    }
}

#[test]
fn invalid_optional_metrics_preserve_exact_terminal_status() {
    let mut state = ReapState::new(2).unwrap();
    state.observe(2, 7 << 8, counters(-1));
    state.observe(3, 0, counters(0));
    let collected = state.finish_collected().unwrap();
    assert_eq!(collected.status, 7 << 8);
    assert!(collected.metrics.is_err());
}

#[test]
fn invalid_observation_prevents_metrics_but_preserves_known_status() {
    let mut state = ReapState::new(2).unwrap();
    state.observe(2, libc::SIGKILL, counters(0));
    state.observe(2, 0, counters(99));
    let collected = state.finish_collected().unwrap();
    assert_eq!(collected.status, libc::SIGKILL);
    assert!(collected.metrics.is_err());
}

#[test]
fn missing_actual_terminal_status_still_fails_collection() {
    assert!(ReapState::new(2).unwrap().finish_collected().is_err());
    let mut state = ReapState::new(2).unwrap();
    state.observe(2, (libc::SIGSTOP << 8) | 0x7f, counters(0));
    assert!(state.finish_collected().is_err());
}
