//! Optional evidence buffer. This has no cleanup or terminal-result authority.
use hearthrun_launcher::wire::guest_rusage::Metrics;
use std::io;
use std::os::unix::process::ExitStatusExt;
use std::process::ExitStatus;

pub(super) struct Observation {
    pub(super) raw_status: i32,
    pub(super) observed_ns: u64,
    pub(super) metrics: Option<Metrics>,
}

// Facts captured before the owned stop closes control or sends any signal.
// This context changes optional evidence only, never cleanup authority.
pub(super) enum StopContext {
    Forced,
    NormalCleanup {
        control_closed: bool,
        launcher_success: bool,
        streams_closed: bool,
    },
}

pub(super) struct ExitContext {
    pub(super) released: bool,
    pub(super) ready_pid: Option<u32>,
    pub(super) sender_pid: u32,
}

#[derive(Default)]
pub(super) struct PendingExit {
    row: Option<Observation>,
}

impl PendingExit {
    // UID, nonce, payload bounds and descriptor count are validated by wire.
    pub(super) fn record(
        &mut self,
        context: ExitContext,
        raw_status: i32,
        metrics: Option<Metrics>,
        observed_ns: u64,
    ) -> io::Result<()> {
        let status = ExitStatus::from_raw(raw_status);
        if !context.released
            || context.ready_pid != Some(context.sender_pid)
            || self.row.is_some()
            || !(status.code().is_some() || status.signal().is_some())
        {
            self.invalidate_metrics();
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "unrecognized optional guest exit observation",
            ));
        }
        self.row = Some(Observation {
            raw_status,
            observed_ns,
            metrics,
        });
        Ok(())
    }

    pub(super) fn invalidate_metrics(&mut self) {
        if let Some(row) = self.row.as_mut() {
            row.metrics = None;
        }
    }

    pub(super) fn on_stop(&mut self, context: StopContext) {
        if !matches!(
            context,
            StopContext::NormalCleanup {
                control_closed: true,
                launcher_success: true,
                streams_closed: true,
            }
        ) {
            self.invalidate_metrics();
        }
    }

    // Emit once at the existing quiescence hook. A closed channel without any
    // control error and a successfully reaped launcher exclude a valid prefix
    // followed by duplicate or invalid data. This never changes job outcome.
    pub(super) fn take(
        &mut self,
        control_closed: bool,
        launcher_success: bool,
    ) -> Option<Observation> {
        if !control_closed || !launcher_success {
            self.invalidate_metrics();
        }
        self.row.take()
    }
}

#[cfg(test)]
#[path = "guest_rusage_observation_tests.rs"]
mod tests;
