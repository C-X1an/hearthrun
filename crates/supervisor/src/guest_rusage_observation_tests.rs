use super::*;

fn context(released: bool, ready_pid: Option<u32>, sender_pid: u32) -> ExitContext {
    ExitContext {
        released,
        ready_pid,
        sender_pid,
    }
}

fn metrics() -> Metrics {
    Metrics {
        wait4_user_cpu_us: 11,
        wait4_system_cpu_us: 7,
        wait4_max_rss_bytes: 4096,
    }
}

#[test]
fn ordinary_exit_without_metrics_remains_observable() {
    let mut pending = PendingExit::default();
    pending
        .record(context(true, Some(42), 42), 7 << 8, None, 100)
        .unwrap();
    let row = pending.take(true, true).unwrap();
    assert_eq!(row.raw_status, 7 << 8);
    assert_eq!(row.observed_ns, 100);
    assert_eq!(row.metrics, None);
}

#[test]
fn metrics_require_released_ready_init_and_terminal_status() {
    for (released, ready, sender, status) in [
        (false, Some(42), 42, 0),
        (true, None, 42, 0),
        (true, Some(42), 43, 0),
        (true, Some(42), 42, (libc::SIGSTOP << 8) | 0x7f),
    ] {
        let mut pending = PendingExit::default();
        assert!(pending
            .record(context(released, ready, sender), status, Some(metrics()), 1)
            .is_err());
        assert!(pending.take(true, true).is_none());
    }
}

#[test]
fn duplicate_exit_discards_metrics_without_replacing_status() {
    let mut pending = PendingExit::default();
    pending
        .record(context(true, Some(42), 42), 0, Some(metrics()), 100)
        .unwrap();
    assert!(pending
        .record(context(true, Some(42), 42), 1 << 8, Some(metrics()), 200)
        .is_err());
    let row = pending.take(true, true).unwrap();
    assert_eq!(row.raw_status, 0);
    assert_eq!(row.metrics, None);
}

#[test]
fn malformed_control_or_stop_invalidates_only_metrics() {
    let mut pending = PendingExit::default();
    pending
        .record(
            context(true, Some(42), 42),
            libc::SIGKILL,
            Some(metrics()),
            100,
        )
        .unwrap();
    pending.invalidate_metrics();
    let row = pending.take(true, true).unwrap();
    assert_eq!(row.raw_status, libc::SIGKILL);
    assert_eq!(row.metrics, None);
}

#[test]
fn evidence_requires_closed_control_and_successful_launcher() {
    for (closed, successful) in [(false, true), (true, false), (false, false)] {
        let mut pending = PendingExit::default();
        pending
            .record(context(true, Some(42), 42), 0, Some(metrics()), 100)
            .unwrap();
        assert_eq!(pending.take(closed, successful).unwrap().metrics, None);
    }
    let mut pending = PendingExit::default();
    pending
        .record(context(true, Some(42), 42), 0, Some(metrics()), 100)
        .unwrap();
    assert_eq!(pending.take(true, true).unwrap().metrics, Some(metrics()));
    assert!(pending.take(true, true).is_none());
}

// Regression target: unconditional evidence invalidation on the scheduler's
// normal post-reap cleanup path, while its deadline watcher is still pending.
// Lifecycle supplies these facts before closing anything in its owned stop.
#[test]
fn normal_cleanup_after_authenticated_closed_successful_reap_keeps_metrics() {
    let mut pending = PendingExit::default();
    pending
        .record(context(true, Some(42), 42), 0, Some(metrics()), 100)
        .unwrap();
    pending.on_stop(StopContext::NormalCleanup {
        control_closed: true,
        launcher_success: true,
        streams_closed: true,
    });
    let row = pending.take(true, true).unwrap();
    assert_eq!(row.raw_status, 0);
    assert_eq!(row.observed_ns, 100);
    assert_eq!(row.metrics, Some(metrics()));

    assert!(pending.take(true, true).is_none());
}

#[test]
fn normal_cleanup_with_incomplete_evidence_refuses_metrics() {
    for (control_closed, launcher_success, streams_closed) in [
        (false, true, true),
        (true, false, true),
        (true, true, false),
        (false, false, false),
    ] {
        let mut pending = PendingExit::default();
        pending
            .record(context(true, Some(42), 42), 7 << 8, Some(metrics()), 100)
            .unwrap();
        pending.on_stop(StopContext::NormalCleanup {
            control_closed,
            launcher_success,
            streams_closed,
        });
        // Closing/reaping later must not repair a forced-close observation.
        let row = pending.take(true, true).unwrap();
        assert_eq!(row.raw_status, 7 << 8);
        assert_eq!(row.observed_ns, 100);
        assert_eq!(row.metrics, None);
    }
}

#[test]
fn forced_stop_after_complete_evidence_still_refuses_metrics() {
    let mut pending = PendingExit::default();
    pending
        .record(context(true, Some(42), 42), 0, Some(metrics()), 100)
        .unwrap();
    pending.on_stop(StopContext::NormalCleanup {
        control_closed: true,
        launcher_success: true,
        streams_closed: true,
    });
    // The same forced context is used by cancel, timeout and error cleanup.
    pending.on_stop(StopContext::Forced);
    let row = pending.take(true, true).unwrap();
    assert_eq!(row.raw_status, 0);
    assert_eq!(row.metrics, None);
}

#[test]
fn normal_cleanup_cannot_restore_metrics_after_control_error() {
    let mut pending = PendingExit::default();
    pending
        .record(context(true, Some(42), 42), 0, Some(metrics()), 100)
        .unwrap();
    pending.invalidate_metrics();
    pending.on_stop(StopContext::NormalCleanup {
        control_closed: true,
        launcher_success: true,
        streams_closed: true,
    });
    let row = pending.take(true, true).unwrap();
    assert_eq!(row.metrics, None);
}

#[test]
fn normal_cleanup_cannot_restore_metrics_after_duplicate_exit() {
    let mut pending = PendingExit::default();
    pending
        .record(context(true, Some(42), 42), 0, Some(metrics()), 100)
        .unwrap();
    assert!(pending
        .record(context(true, Some(42), 42), 1 << 8, Some(metrics()), 200)
        .is_err());
    pending.on_stop(StopContext::NormalCleanup {
        control_closed: true,
        launcher_success: true,
        streams_closed: true,
    });
    let row = pending.take(true, true).unwrap();
    assert_eq!(row.raw_status, 0);
    assert_eq!(row.observed_ns, 100);
    assert_eq!(row.metrics, None);
}

#[test]
fn ordinary_exit_omission_remains_explicit_after_normal_cleanup() {
    let mut pending = PendingExit::default();
    pending
        .record(context(true, Some(42), 42), 0, None, 100)
        .unwrap();
    pending.on_stop(StopContext::NormalCleanup {
        control_closed: true,
        launcher_success: true,
        streams_closed: true,
    });
    let row = pending.take(true, true).unwrap();
    assert_eq!(row.metrics, None);
}
