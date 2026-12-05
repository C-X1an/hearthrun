//! Native filesystem regression for an uncertain terminal metadata rename.
use super::*;
use crate::artifacts::{Publisher, Stream};
use serde_json::json;
use std::os::unix::fs::DirBuilderExt;

fn checkpoint(
    store: &mut Store,
    publisher: &Publisher,
    id: char,
    request: char,
    stdout: &[u8],
) -> JobRecord {
    let job_id = id.to_string().repeat(32);
    let submission = Submission {
        request_id: request.to_string().repeat(32),
        profile_id: "example".into(),
        stage_id: "33333333333333333333333333333333".into(),
        argv: vec!["empty".into()],
        wall_ms: 1000,
    };
    let mut record = JobRecord::intent(
        store.instance_id().into(),
        job_id.clone(),
        &submission,
        "a".repeat(64),
        "a".repeat(64),
        "a".repeat(64),
        "b".repeat(64),
        "2026-01-01T00:00:00Z".into(),
    )
    .unwrap();
    store.write(&record).unwrap();
    for (state, stage) in [
        ("STARTING", "CGROUP_CREATED"),
        ("CLEANUP_PENDING", "EXEC_RELEASED"),
        ("EXPORTING", "CLEANED"),
    ] {
        record.sequence += 1;
        record.state = state.into();
        record.launch_stage = stage.into();
        if state == "EXPORTING" {
            record.cleanup_confirmed = true;
            record.observed_exit = Some(ObservedExit {
                exit_code: Some(0),
                signal: None,
            });
        }
        store.write(&record).unwrap();
    }
    let metadata = json!({"status":"SUCCEEDED","cleanup_confirmed":true,"policy_sha256":"b".repeat(64),
        "environment_id":"journal-reopen-test","exit_code":0,"signal":null,"stdout_truncated":false,"stderr_truncated":false});
    let result = publisher
        .commit(&job_id, metadata, None, stdout, b"")
        .unwrap();
    record.sequence += 1;
    record.state = "SUCCEEDED".into();
    record.result_digest = Some(result.result_digest);
    record
}

#[test]
fn uncertain_terminal_rename_requires_successful_startup_sync() {
    let root = PathBuf::from(
        std::env::var_os("HEARTHRUN_ARTIFACT_TEST_ROOT")
            .expect("set HEARTHRUN_ARTIFACT_TEST_ROOT to the dedicated capped tmpfs"),
    );
    assert_eq!(root.canonicalize().unwrap(), root);
    let uid = rustix::process::geteuid().as_raw();
    let mount = open_root(&root, uid).unwrap();
    let space = fs::fstatvfs(&mount).unwrap();
    assert_ne!(uid, 0);
    assert_eq!(fs::fstatfs(&mount).unwrap().f_type as u64, 0x0102_1994);
    assert!((1..=128 * 1024 * 1024).contains(&(space.f_blocks * space.f_frsize)));
    let state = root.join(format!("journal-reopen-{}", random_id().unwrap()));
    std::fs::DirBuilder::new()
        .mode(0o700)
        .create(&state)
        .unwrap();
    let mut store = Store::open(&state).unwrap();
    let publisher = Publisher::open(&state).unwrap();

    let prior = checkpoint(&mut store, &publisher, 'a', '1', b"prior result");
    store.write(&prior).unwrap();
    let candidate = checkpoint(&mut store, &publisher, 'b', '2', b"durable result bytes");
    let error = store
        .write_with_directory_sync(&candidate, |_| Err(rustix::io::Errno::IO))
        .unwrap_err();
    assert_eq!(error.kind, ErrorKind::IoUncertain);
    assert_eq!(
        error.io_error().and_then(io::Error::raw_os_error),
        Some(libc::EIO)
    );
    assert!(store.frozen.get());
    let named = state
        .join("records")
        .join(format!("{}.json", candidate.job_id));
    assert_eq!(
        decode_record(&std::fs::read(named).unwrap()).unwrap(),
        candidate
    );
    drop(publisher);
    drop(store);

    let dir_identity = |path: &Path| {
        let stat = fs::stat(path).unwrap();
        (stat.st_dev, stat.st_ino)
    };
    let directories = [dir_identity(&state.join("records")), dir_identity(&state)];
    let diagnostics = [
        "cannot sync recovered records directory",
        "cannot sync recovered state root",
    ];
    for (fail_at, &diagnostic) in diagnostics.iter().enumerate() {
        let mut calls = 0;
        let result = Store::open_with_directory_sync(&state, |fd| {
            let stat = fs::fstat(fd).unwrap();
            assert_eq!((stat.st_dev, stat.st_ino), directories[calls]);
            calls += 1;
            if calls == fail_at + 1 {
                Err(rustix::io::Errno::IO)
            } else {
                fs::fsync(fd)
            }
        });
        let Err(error) = result else {
            panic!("startup accepted journal without required directory sync")
        };
        assert_eq!(error.kind, ErrorKind::IoUncertain);
        assert_eq!(error.message, diagnostic);
        assert_eq!(
            error.io_error().and_then(io::Error::raw_os_error),
            Some(libc::EIO)
        );
        assert_eq!(calls, fail_at + 1);
        println!("startup_refused={diagnostic:?} errno=EIO terminal_reply=false");
    }

    let store = Store::open(&state).unwrap();
    let publisher = Publisher::open(&state).unwrap();
    let records = store.records().unwrap();
    assert_eq!(records, vec![prior.clone(), candidate.clone()]);
    for (record, bytes) in [
        (prior, b"prior result".as_slice()),
        (candidate, b"durable result bytes".as_slice()),
    ] {
        assert_eq!(
            publisher
                .read_stream(
                    &record.job_id,
                    record.result_digest.as_deref().unwrap(),
                    Stream::Stdout
                )
                .unwrap(),
            bytes
        );
    }
    println!("later_startup_sync=verified existing_receipts=2 earlier_write_acknowledged=false");
}

// One-shot and thread-local: another concurrently running Store test cannot
// consume this failure. The production Store contains no fault control.
thread_local! {
    static FAIL_NEXT_TEMPORARY_SYNC: Cell<bool> = const { Cell::new(false) };
}

pub(super) fn before_temporary_file_sync() -> io::Result<()> {
    if FAIL_NEXT_TEMPORARY_SYNC.with(|flag| flag.replace(false)) {
        Err(io::Error::from_raw_os_error(libc::EIO))
    } else {
        Ok(())
    }
}

struct TemporarySyncFailure;

impl TemporarySyncFailure {
    fn arm() -> Self {
        assert!(!FAIL_NEXT_TEMPORARY_SYNC.with(|flag| flag.replace(true)));
        Self
    }

    fn pending(&self) -> bool {
        FAIL_NEXT_TEMPORARY_SYNC.with(Cell::get)
    }
}

impl Drop for TemporarySyncFailure {
    fn drop(&mut self) {
        FAIL_NEXT_TEMPORARY_SYNC.with(|flag| flag.set(false));
    }
}

#[test]
fn terminal_temporary_file_sync_error_preserves_uncertain_state_and_refuses_restart() {
    use crate::scheduler::{Config, Scheduler};
    use std::os::unix::fs::{MetadataExt, PermissionsExt};

    let root = PathBuf::from(
        std::env::var_os("HEARTHRUN_ARTIFACT_TEST_ROOT")
            .expect("set HEARTHRUN_ARTIFACT_TEST_ROOT to the dedicated capped tmpfs"),
    );
    assert!(root.is_absolute() && root.canonicalize().unwrap() == root);
    let uid = rustix::process::geteuid().as_raw();
    let mount = open_root(&root, uid).unwrap();
    let space = fs::fstatvfs(&mount).unwrap();
    assert_ne!(uid, 0);
    assert_eq!(fs::fstatfs(&mount).unwrap().f_type as u64, 0x0102_1994);
    assert!((1..=128 * 1024 * 1024).contains(&(space.f_blocks * space.f_frsize)));
    let state = root.join(format!("terminal-file-sync-{}", random_id().unwrap()));
    std::fs::DirBuilder::new()
        .mode(0o700)
        .create(&state)
        .unwrap();
    let mut store = Store::open(&state).unwrap();
    let publisher = Publisher::open(&state).unwrap();

    let prior = checkpoint(&mut store, &publisher, 'a', '1', b"prior verified bytes");
    store.write(&prior).unwrap();
    let candidate = checkpoint(&mut store, &publisher, 'b', '2', b"complete subject bundle");
    let records = state.join("records");
    let named = records.join(format!("{}.json", candidate.job_id));
    let old_named = std::fs::read(&named).unwrap();
    let old_record = decode_record(&old_named).unwrap();
    assert_eq!(old_record.state, "EXPORTING");
    assert!(old_record.cleanup_confirmed && old_record.result_digest.is_none());
    let old_catalog = std::fs::read(records.join(CATALOG_NAME)).unwrap();
    let prior_named = records.join(format!("{}.json", prior.job_id));
    let prior_record_bytes = std::fs::read(&prior_named).unwrap();
    assert!(store.records().unwrap().contains(&old_record));

    for (record, expected) in [
        (&prior, b"prior verified bytes".as_slice()),
        (&candidate, b"complete subject bundle".as_slice()),
    ] {
        assert_eq!(
            publisher
                .read_stream(
                    &record.job_id,
                    record.result_digest.as_deref().unwrap(),
                    Stream::Stdout
                )
                .unwrap(),
            expected
        );
    }
    assert!(!std::fs::read_dir(&records).unwrap().any(|entry| entry
        .unwrap()
        .file_name()
        .to_string_lossy()
        .starts_with(".tmp-")));

    let fault = TemporarySyncFailure::arm();
    let outcome = store.write(&candidate);
    let pending = fault.pending();
    drop(fault);
    assert!(
        !pending,
        "actual Store temporary-file sync injection was not reached"
    );
    let error = outcome.expect_err("failed temporary-file sync acknowledged terminal metadata");
    assert_eq!(error.kind, ErrorKind::IoUncertain);
    assert_eq!(error.message, "cannot sync metadata temporary");
    assert_eq!(
        error.io_error().and_then(io::Error::raw_os_error),
        Some(libc::EIO)
    );
    assert!(store.is_frozen());
    assert_eq!(std::fs::read(&named).unwrap(), old_named);
    assert_eq!(
        std::fs::read(records.join(CATALOG_NAME)).unwrap(),
        old_catalog
    );

    let temporary: Vec<_> = std::fs::read_dir(&records)
        .unwrap()
        .map(|entry| entry.unwrap().path())
        .filter(|path| {
            path.file_name()
                .unwrap()
                .to_string_lossy()
                .starts_with(".tmp-")
        })
        .collect();
    assert_eq!(temporary.len(), 1);
    let uncertain_path = &temporary[0];
    let info = uncertain_path.symlink_metadata().unwrap();
    assert!(
        info.is_file()
            && info.uid() == uid
            && info.nlink() == 1
            && info.permissions().mode() & 0o7777 == 0o600
    );
    let uncertain_bytes = std::fs::read(uncertain_path).unwrap();
    assert_eq!(uncertain_bytes, encode_record(&candidate).unwrap());
    assert_eq!(decode_record(&uncertain_bytes).unwrap(), candidate);

    let refused = store.records().unwrap_err();
    assert_eq!(refused.kind, ErrorKind::IoUncertain);
    assert_eq!(
        refused.message,
        "unfinished metadata temporary requires offline recovery"
    );
    let Request::Submit(submission) =
        protocol::parse_request(candidate.canonical_request.as_bytes()).unwrap()
    else {
        panic!("checkpoint is not a submission")
    };
    let refused = store.lookup_request(&submission).unwrap_err();
    assert_eq!(refused.kind, ErrorKind::IoUncertain);
    assert_eq!(
        refused.message,
        "unfinished metadata temporary requires offline recovery"
    );
    let frozen = store.write(&candidate).unwrap_err();
    assert_eq!(frozen.kind, ErrorKind::IoUncertain);
    assert_eq!(
        frozen.message,
        "journal is frozen after an earlier persistence failure"
    );
    assert_eq!(std::fs::read(&named).unwrap(), old_named);
    assert_eq!(
        std::fs::read(records.join(CATALOG_NAME)).unwrap(),
        old_catalog
    );
    assert_eq!(std::fs::read(uncertain_path).unwrap(), uncertain_bytes);
    assert_eq!(std::fs::read_dir(&records).unwrap().count(), 4);
    let bundle_snapshot = [&prior, &candidate].map(|record| {
        let directory = state.join("results").join(&record.job_id);
        ["result.json", "stdout.bin", "stderr.bin"]
            .map(|name| std::fs::read(directory.join(name)).unwrap())
    });
    for (record, expected) in [
        (&prior, b"prior verified bytes".as_slice()),
        (&candidate, b"complete subject bundle".as_slice()),
    ] {
        assert_eq!(
            publisher
                .read_stream(
                    &record.job_id,
                    record.result_digest.as_deref().unwrap(),
                    Stream::Stdout
                )
                .unwrap(),
            expected
        );
    }
    drop(publisher);
    drop(store);

    // Preserved uncertain metadata takes precedence over startup sync, doctor,
    // cgroup probing or scheduler recovery. No temporary is adopted or deleted.
    let refused = Store::open_with_directory_sync(&state, |_| {
        panic!("startup sync preceded uncertain metadata refusal")
    })
    .err()
    .expect("restart accepted uncertain metadata");
    assert_eq!(refused.kind, ErrorKind::IoUncertain);
    assert_eq!(
        refused.message,
        "unfinished metadata temporary requires offline recovery"
    );
    let refused = Scheduler::open(Config {
        state: state.clone(),
        root: None,
        launcher: state.join("never-launcher"),
        doctor: state.join("never-doctor"),
    })
    .err()
    .expect("scheduler opened uncertain Store");
    let refused = refused
        .downcast_ref::<StoreError>()
        .expect("Store refusal did not precede doctor or recovery");
    assert_eq!(refused.kind, ErrorKind::IoUncertain);
    assert_eq!(
        refused.message,
        "unfinished metadata temporary requires offline recovery"
    );
    assert!(!state.join("scratch").exists());
    assert!(!state.join("never-launcher").exists() && !state.join("never-doctor").exists());
    assert_eq!(std::fs::read(&named).unwrap(), old_named);
    assert_eq!(
        std::fs::read(records.join(CATALOG_NAME)).unwrap(),
        old_catalog
    );
    assert_eq!(std::fs::read(uncertain_path).unwrap(), uncertain_bytes);
    assert_eq!(std::fs::read_dir(&records).unwrap().count(), 4);
    assert_eq!(std::fs::read(&prior_named).unwrap(), prior_record_bytes);
    for (record, bytes) in [&prior, &candidate].into_iter().zip(bundle_snapshot) {
        let directory = state.join("results").join(&record.job_id);
        let observed = ["result.json", "stdout.bin", "stderr.bin"]
            .map(|name| std::fs::read(directory.join(name)).unwrap());
        assert_eq!(observed, bytes);
    }
    println!("terminal_metadata_file_sync errno=EIO write_acknowledged=false named_state=EXPORTING subject_bundle=complete prior_result=verified mutation=frozen retry_lookup=refused restart=refused uncertain_temporary=preserved scratch_created=false");
}

// Additional failures are scoped to this test thread and consumed only at the
// selected actual Store seam. These are modeled I/O errors, not kernel faults.
const WRITE_PREFIX_BYTES: usize = 8;

#[derive(Clone, Copy, Eq, PartialEq)]
enum TerminalMetadataFault {
    TemporaryWrite,
    ExistingRecordRename,
}

impl TerminalMetadataFault {
    fn diagnostic(self) -> &'static str {
        match self {
            Self::TemporaryWrite => "cannot write metadata temporary",
            Self::ExistingRecordRename => "cannot atomically replace metadata",
        }
    }

    fn label(self) -> &'static str {
        match self {
            Self::TemporaryWrite => "temporary_write_after_8_byte_prefix",
            Self::ExistingRecordRename => "existing_record_rename_before_syscall",
        }
    }
}

thread_local! {
    static TERMINAL_METADATA_FAILURE: Cell<Option<TerminalMetadataFault>> = const { Cell::new(None) };
}

fn consume_terminal_fault(point: TerminalMetadataFault) -> bool {
    TERMINAL_METADATA_FAILURE.with(|pending| {
        if pending.get() == Some(point) {
            pending.set(None);
            true
        } else {
            false
        }
    })
}

pub(super) fn before_temporary_file_write(
    file: &mut std::fs::File,
    bytes: &[u8],
) -> io::Result<()> {
    if consume_terminal_fault(TerminalMetadataFault::TemporaryWrite) {
        // Persist one finite real prefix, then model EIO. The ordinary complete
        // write/sync/rename path remains intact whenever no fault is armed.
        assert!(bytes.len() > WRITE_PREFIX_BYTES);
        file.write_all(&bytes[..WRITE_PREFIX_BYTES])?;
        Err(io::Error::from_raw_os_error(libc::EIO))
    } else {
        Ok(())
    }
}

pub(super) fn before_existing_record_rename() -> io::Result<()> {
    if consume_terminal_fault(TerminalMetadataFault::ExistingRecordRename) {
        Err(io::Error::from_raw_os_error(libc::EIO))
    } else {
        Ok(())
    }
}

struct TerminalMetadataFailure;

impl TerminalMetadataFailure {
    fn arm(point: TerminalMetadataFault) -> Self {
        assert!(!FAIL_NEXT_TEMPORARY_SYNC.with(Cell::get));
        assert!(TERMINAL_METADATA_FAILURE
            .with(|pending| pending.replace(Some(point)))
            .is_none());
        Self
    }

    fn pending(&self) -> bool {
        TERMINAL_METADATA_FAILURE.with(|pending| pending.get().is_some())
    }
}

impl Drop for TerminalMetadataFailure {
    fn drop(&mut self) {
        TERMINAL_METADATA_FAILURE.with(|pending| pending.set(None));
    }
}

#[test]
fn terminal_temporary_file_write_error_preserves_partial_evidence_and_refuses_restart() {
    observe_terminal_metadata_error(TerminalMetadataFault::TemporaryWrite);
}

#[test]
fn terminal_existing_record_rename_error_preserves_complete_evidence_and_refuses_restart() {
    observe_terminal_metadata_error(TerminalMetadataFault::ExistingRecordRename);
}

fn observe_terminal_metadata_error(point: TerminalMetadataFault) {
    use crate::scheduler::{Config, Scheduler};
    use std::os::unix::fs::{MetadataExt, PermissionsExt};

    let root = PathBuf::from(
        std::env::var_os("HEARTHRUN_ARTIFACT_TEST_ROOT")
            .expect("set HEARTHRUN_ARTIFACT_TEST_ROOT to the dedicated capped tmpfs"),
    );
    assert!(root.is_absolute() && root.canonicalize().unwrap() == root);
    let uid = rustix::process::geteuid().as_raw();
    let mount = open_root(&root, uid).unwrap();
    let space = fs::fstatvfs(&mount).unwrap();
    assert_ne!(uid, 0);
    assert_eq!(fs::fstatfs(&mount).unwrap().f_type as u64, 0x0102_1994);
    assert!((1..=128 * 1024 * 1024).contains(&(space.f_blocks * space.f_frsize)));
    let state = root.join(format!("terminal-write-rename-{}", random_id().unwrap()));
    std::fs::DirBuilder::new()
        .mode(0o700)
        .create(&state)
        .unwrap();
    let mut store = Store::open(&state).unwrap();
    let publisher = Publisher::open(&state).unwrap();

    let prior = checkpoint(&mut store, &publisher, 'a', '1', b"prior verified bytes");
    store.write(&prior).unwrap();
    let candidate = checkpoint(&mut store, &publisher, 'b', '2', b"complete subject bundle");
    let records = state.join("records");
    let named = records.join(format!("{}.json", candidate.job_id));
    let old_named = std::fs::read(&named).unwrap();
    let old_record = decode_record(&old_named).unwrap();
    assert_eq!(old_record.state, "EXPORTING");
    assert!(old_record.cleanup_confirmed && old_record.result_digest.is_none());
    let old_catalog = std::fs::read(records.join(CATALOG_NAME)).unwrap();
    let prior_named = records.join(format!("{}.json", prior.job_id));
    let prior_record_bytes = std::fs::read(&prior_named).unwrap();
    assert!(store.records().unwrap().contains(&old_record));

    for (record, expected) in [
        (&prior, b"prior verified bytes".as_slice()),
        (&candidate, b"complete subject bundle".as_slice()),
    ] {
        assert_eq!(
            publisher
                .read_stream(
                    &record.job_id,
                    record.result_digest.as_deref().unwrap(),
                    Stream::Stdout
                )
                .unwrap(),
            expected
        );
    }
    assert!(!std::fs::read_dir(&records).unwrap().any(|entry| entry
        .unwrap()
        .file_name()
        .to_string_lossy()
        .starts_with(".tmp-")));

    let fault = TerminalMetadataFailure::arm(point);
    let outcome = store.write(&candidate);
    let pending = fault.pending();
    drop(fault);
    assert!(
        !pending,
        "actual Store terminal write/rename injection was not reached"
    );
    let error = outcome.expect_err("failed terminal metadata operation acknowledged Store success");
    assert_eq!(error.kind, ErrorKind::IoUncertain);
    assert_eq!(error.message, point.diagnostic());
    assert_eq!(
        error.io_error().and_then(io::Error::raw_os_error),
        Some(libc::EIO)
    );
    assert!(store.is_frozen());
    assert_eq!(std::fs::read(&named).unwrap(), old_named);
    assert_eq!(
        std::fs::read(records.join(CATALOG_NAME)).unwrap(),
        old_catalog
    );

    let temporary: Vec<_> = std::fs::read_dir(&records)
        .unwrap()
        .map(|entry| entry.unwrap().path())
        .filter(|path| {
            path.file_name()
                .unwrap()
                .to_string_lossy()
                .starts_with(".tmp-")
        })
        .collect();
    assert_eq!(temporary.len(), 1);
    let uncertain_path = &temporary[0];
    let info = uncertain_path.symlink_metadata().unwrap();
    assert!(
        info.is_file()
            && info.uid() == uid
            && info.nlink() == 1
            && info.permissions().mode() & 0o7777 == 0o600
    );
    let uncertain_bytes = std::fs::read(uncertain_path).unwrap();
    let complete_bytes = encode_record(&candidate).unwrap();
    let expected_uncertain = match point {
        TerminalMetadataFault::TemporaryWrite => &complete_bytes[..WRITE_PREFIX_BYTES],
        TerminalMetadataFault::ExistingRecordRename => complete_bytes.as_slice(),
    };
    assert_eq!(info.len(), expected_uncertain.len() as u64);
    assert_eq!(uncertain_bytes.as_slice(), expected_uncertain);
    match point {
        TerminalMetadataFault::TemporaryWrite => assert!(decode_record(&uncertain_bytes).is_err()),
        TerminalMetadataFault::ExistingRecordRename => {
            assert_eq!(decode_record(&uncertain_bytes).unwrap(), candidate)
        }
    }

    let refused = store.records().unwrap_err();
    assert_eq!(refused.kind, ErrorKind::IoUncertain);
    assert_eq!(
        refused.message,
        "unfinished metadata temporary requires offline recovery"
    );
    let Request::Submit(submission) =
        protocol::parse_request(candidate.canonical_request.as_bytes()).unwrap()
    else {
        panic!("checkpoint is not a submission")
    };
    let refused = store.lookup_request(&submission).unwrap_err();
    assert_eq!(refused.kind, ErrorKind::IoUncertain);
    assert_eq!(
        refused.message,
        "unfinished metadata temporary requires offline recovery"
    );
    let frozen = store.write(&candidate).unwrap_err();
    assert_eq!(frozen.kind, ErrorKind::IoUncertain);
    assert_eq!(
        frozen.message,
        "journal is frozen after an earlier persistence failure"
    );
    assert_eq!(std::fs::read(&named).unwrap(), old_named);
    assert_eq!(
        std::fs::read(records.join(CATALOG_NAME)).unwrap(),
        old_catalog
    );
    assert_eq!(std::fs::read(uncertain_path).unwrap(), uncertain_bytes);
    assert_eq!(std::fs::read_dir(&records).unwrap().count(), 4);
    let bundle_snapshot = [&prior, &candidate].map(|record| {
        let directory = state.join("results").join(&record.job_id);
        ["result.json", "stdout.bin", "stderr.bin"]
            .map(|name| std::fs::read(directory.join(name)).unwrap())
    });
    for (record, expected) in [
        (&prior, b"prior verified bytes".as_slice()),
        (&candidate, b"complete subject bundle".as_slice()),
    ] {
        assert_eq!(
            publisher
                .read_stream(
                    &record.job_id,
                    record.result_digest.as_deref().unwrap(),
                    Stream::Stdout
                )
                .unwrap(),
            expected
        );
    }
    drop(publisher);
    drop(store);

    // Preserved uncertain metadata takes precedence over startup sync, doctor,
    // cgroup probing or scheduler recovery. No temporary is adopted or deleted.
    let refused = Store::open_with_directory_sync(&state, |_| {
        panic!("startup sync preceded uncertain metadata refusal")
    })
    .err()
    .expect("restart accepted uncertain metadata");
    assert_eq!(refused.kind, ErrorKind::IoUncertain);
    assert_eq!(
        refused.message,
        "unfinished metadata temporary requires offline recovery"
    );
    let refused = Scheduler::open(Config {
        state: state.clone(),
        root: None,
        launcher: state.join("never-launcher"),
        doctor: state.join("never-doctor"),
    })
    .err()
    .expect("scheduler opened uncertain Store");
    let refused = refused
        .downcast_ref::<StoreError>()
        .expect("Store refusal did not precede doctor or recovery");
    assert_eq!(refused.kind, ErrorKind::IoUncertain);
    assert_eq!(
        refused.message,
        "unfinished metadata temporary requires offline recovery"
    );
    assert!(!state.join("scratch").exists());
    assert!(!state.join("never-launcher").exists() && !state.join("never-doctor").exists());
    assert_eq!(std::fs::read(&named).unwrap(), old_named);
    assert_eq!(
        std::fs::read(records.join(CATALOG_NAME)).unwrap(),
        old_catalog
    );
    assert_eq!(std::fs::read(uncertain_path).unwrap(), uncertain_bytes);
    assert_eq!(std::fs::read_dir(&records).unwrap().count(), 4);
    assert_eq!(std::fs::read(&prior_named).unwrap(), prior_record_bytes);
    for (record, bytes) in [&prior, &candidate].into_iter().zip(bundle_snapshot) {
        let directory = state.join("results").join(&record.job_id);
        let observed = ["result.json", "stdout.bin", "stderr.bin"]
            .map(|name| std::fs::read(directory.join(name)).unwrap());
        assert_eq!(observed, bytes);
    }
    println!("terminal_metadata_fault={} modeled_errno=EIO retained_temporary_bytes={} complete_terminal_bytes={} write_acknowledged=false named_state=EXPORTING subject_bundle=complete prior_result=verified mutation=frozen retry_lookup=refused restart=refused uncertain_temporary=preserved scratch_created=false", point.label(), uncertain_bytes.len(), complete_bytes.len());
}

// Catalog-only modeled EIO: the new record's ordinary write/sync/publication
// must complete before this one-shot failure can be consumed.
thread_local! {
    static FAIL_NEXT_CATALOG_TEMPORARY_SYNC: Cell<bool> = const { Cell::new(false) };
}

pub(super) fn before_catalog_temporary_file_sync() -> io::Result<()> {
    if FAIL_NEXT_CATALOG_TEMPORARY_SYNC.with(|flag| flag.replace(false)) {
        Err(io::Error::from_raw_os_error(libc::EIO))
    } else {
        Ok(())
    }
}

struct CatalogTemporarySyncFailure;

impl CatalogTemporarySyncFailure {
    fn arm() -> Self {
        assert!(!FAIL_NEXT_TEMPORARY_SYNC.with(Cell::get));
        assert!(TERMINAL_METADATA_FAILURE.with(|pending| pending.get().is_none()));
        assert!(!FAIL_NEXT_CATALOG_TEMPORARY_SYNC.with(|flag| flag.replace(true)));
        Self
    }

    fn pending(&self) -> bool {
        FAIL_NEXT_CATALOG_TEMPORARY_SYNC.with(Cell::get)
    }
}

impl Drop for CatalogTemporarySyncFailure {
    fn drop(&mut self) {
        FAIL_NEXT_CATALOG_TEMPORARY_SYNC.with(|flag| flag.set(false));
    }
}

#[test]
fn catalog_temporary_sync_error_preserves_new_intent_and_refuses_restart() {
    use crate::scheduler::{Config, Scheduler};
    use std::os::unix::fs::{MetadataExt, PermissionsExt};

    let root = PathBuf::from(
        std::env::var_os("HEARTHRUN_ARTIFACT_TEST_ROOT")
            .expect("set HEARTHRUN_ARTIFACT_TEST_ROOT to the dedicated capped tmpfs"),
    );
    assert!(root.is_absolute() && root.canonicalize().unwrap() == root);
    let uid = rustix::process::geteuid().as_raw();
    let mount = open_root(&root, uid).unwrap();
    let space = fs::fstatvfs(&mount).unwrap();
    assert_ne!(uid, 0);
    assert_eq!(fs::fstatfs(&mount).unwrap().f_type as u64, 0x0102_1994);
    assert!((1..=128 * 1024 * 1024).contains(&(space.f_blocks * space.f_frsize)));
    let state = root.join(format!("catalog-file-sync-{}", random_id().unwrap()));
    std::fs::DirBuilder::new()
        .mode(0o700)
        .create(&state)
        .unwrap();
    let mut store = Store::open(&state).unwrap();
    let publisher = Publisher::open(&state).unwrap();
    let prior = checkpoint(&mut store, &publisher, 'a', '1', b"prior verified bytes");
    store.write(&prior).unwrap();
    assert_eq!(
        publisher
            .read_stream(
                &prior.job_id,
                prior.result_digest.as_deref().unwrap(),
                Stream::Stdout,
            )
            .unwrap(),
        b"prior verified bytes"
    );
    let submission = Submission {
        request_id: "2".repeat(32),
        profile_id: "example".into(),
        stage_id: "3".repeat(32),
        argv: vec!["empty".into()],
        wall_ms: 1000,
    };
    let candidate = JobRecord::intent(
        store.instance_id().into(),
        "b".repeat(32),
        &submission,
        "a".repeat(64),
        "a".repeat(64),
        "a".repeat(64),
        "b".repeat(64),
        "2026-01-01T00:00:00Z".into(),
    )
    .unwrap();
    let records = state.join("records");
    let catalog_path = records.join(CATALOG_NAME);
    let candidate_path = records.join(format!("{}.json", candidate.job_id));
    let prior_path = records.join(format!("{}.json", prior.job_id));
    let old_catalog = std::fs::read(&catalog_path).unwrap();
    let identity = |path: &Path| {
        let info = path.symlink_metadata().unwrap();
        (info.dev(), info.ino())
    };
    let old_catalog_identity = identity(&catalog_path);
    let prior_identity = identity(&prior_path);
    let prior_bytes = std::fs::read(&prior_path).unwrap();
    let prior_result = state.join("results").join(&prior.job_id);
    let bundle_paths =
        ["result.json", "stdout.bin", "stderr.bin"].map(|name| prior_result.join(name));
    let bundle_before = bundle_paths
        .each_ref()
        .map(|path| (identity(path), std::fs::read(path).unwrap()));
    assert_eq!(store.records().unwrap(), vec![prior.clone()]);
    assert_eq!(store.lookup_request(&submission).unwrap(), None);
    assert!(!candidate_path.exists());
    assert_eq!(std::fs::read_dir(&records).unwrap().count(), 2);

    let fault = CatalogTemporarySyncFailure::arm();
    let outcome = store.write(&candidate);
    let pending = fault.pending();
    drop(fault);
    assert!(
        !pending,
        "actual Store catalog temporary-file sync injection was not reached"
    );
    let error = outcome.expect_err("failed catalog sync acknowledged a new Store admission");
    assert_eq!(error.kind, ErrorKind::IoUncertain);
    assert_eq!(error.message, "cannot sync metadata temporary");
    assert_eq!(
        error.io_error().and_then(io::Error::raw_os_error),
        Some(libc::EIO)
    );
    assert!(store.is_frozen());
    assert_eq!(std::fs::read(&catalog_path).unwrap(), old_catalog);
    assert_eq!(identity(&catalog_path), old_catalog_identity);
    let candidate_bytes = std::fs::read(&candidate_path).unwrap();
    assert_eq!(decode_record(&candidate_bytes).unwrap(), candidate);
    assert_eq!(candidate.state, "QUEUED");
    assert_eq!(candidate.launch_stage, "INTENT");
    assert_eq!(candidate.sequence, 1);
    assert!(!candidate.cleanup_confirmed && candidate.result_digest.is_none());
    assert!(!state.join("results").join(&candidate.job_id).exists());
    let candidate_identity = identity(&candidate_path);
    let temporary: Vec<_> = std::fs::read_dir(&records)
        .unwrap()
        .map(|entry| entry.unwrap().path())
        .filter(|path| {
            path.file_name()
                .unwrap()
                .to_string_lossy()
                .starts_with(".tmp-")
        })
        .collect();
    assert_eq!(temporary.len(), 1);
    let uncertain_path = &temporary[0];
    let info = uncertain_path.symlink_metadata().unwrap();
    assert!(
        info.is_file()
            && info.uid() == uid
            && info.nlink() == 1
            && info.permissions().mode() & 0o7777 == 0o600
    );
    let uncertain_identity = identity(uncertain_path);
    assert_ne!(uncertain_identity, old_catalog_identity);
    assert_ne!(uncertain_identity, candidate_identity);
    let uncertain_bytes = std::fs::read(uncertain_path).unwrap();
    // Independent explicit catalog schema/order oracle, not production encoding.
    let expected_catalog = format!(
        "{{\"v\":1,\"instance_id\":\"{}\",\"entries\":[{{\"job_id\":\"{}\",\"request_id\":\"{}\",\"canonical_request_sha256\":\"{}\"}},{{\"job_id\":\"{}\",\"request_id\":\"{}\",\"canonical_request_sha256\":\"{}\"}}]}}",
        store.instance_id(),
        prior.job_id,
        prior.request_id,
        prior.canonical_request_sha256,
        candidate.job_id,
        candidate.request_id,
        candidate.canonical_request_sha256,
    );
    assert_eq!(uncertain_bytes, expected_catalog.as_bytes());
    assert_eq!(info.len(), expected_catalog.len() as u64);
    let named_catalog: serde_json::Value = serde_json::from_slice(&old_catalog).unwrap();
    assert_eq!(named_catalog["entries"].as_array().unwrap().len(), 1);
    assert_eq!(named_catalog["entries"][0]["job_id"], prior.job_id);
    let replacement: serde_json::Value = serde_json::from_slice(&uncertain_bytes).unwrap();
    assert_eq!(replacement["entries"].as_array().unwrap().len(), 2);
    assert_eq!(replacement["entries"][1]["job_id"], candidate.job_id);

    // Unsorted enumeration can encounter either the candidate or temporary first.
    let assert_refusal = |error: &StoreError| {
        assert_eq!(error.kind, ErrorKind::IoUncertain);
        assert!(matches!(
            error.message,
            "unfinished metadata temporary requires offline recovery"
                | "unindexed durable intent requires offline reconciliation"
        ));
    };
    assert_refusal(&store.records().unwrap_err());
    assert_refusal(&store.lookup_request(&submission).unwrap_err());
    let Request::Submit(prior_submission) =
        protocol::parse_request(prior.canonical_request.as_bytes()).unwrap()
    else {
        panic!("prior record is not a submission")
    };
    assert_refusal(&store.lookup_request(&prior_submission).unwrap_err());
    let frozen = store.write(&candidate).unwrap_err();
    assert_eq!(frozen.kind, ErrorKind::IoUncertain);
    assert_eq!(
        frozen.message,
        "journal is frozen after an earlier persistence failure"
    );
    assert_eq!(
        publisher
            .read_stream(
                &prior.job_id,
                prior.result_digest.as_deref().unwrap(),
                Stream::Stdout,
            )
            .unwrap(),
        b"prior verified bytes"
    );
    drop(publisher);
    drop(store);

    let refused = Store::open_with_directory_sync(&state, |_| {
        panic!("startup sync preceded inconsistent catalog refusal")
    })
    .err()
    .expect("restart accepted uncertain catalog");
    assert_refusal(&refused);
    let refused = Scheduler::open(Config {
        state: state.clone(),
        root: None,
        launcher: state.join("never-launcher"),
        doctor: state.join("never-doctor"),
    })
    .err()
    .expect("scheduler opened inconsistent catalog");
    assert_refusal(
        refused
            .downcast_ref::<StoreError>()
            .expect("Store refusal did not precede doctor or recovery"),
    );
    assert!(!state.join("scratch").exists());
    assert!(!state.join("never-launcher").exists() && !state.join("never-doctor").exists());
    assert_eq!(std::fs::read(&catalog_path).unwrap(), old_catalog);
    assert_eq!(identity(&catalog_path), old_catalog_identity);
    assert_eq!(std::fs::read(&prior_path).unwrap(), prior_bytes);
    assert_eq!(identity(&prior_path), prior_identity);
    assert_eq!(std::fs::read(&candidate_path).unwrap(), candidate_bytes);
    assert_eq!(identity(&candidate_path), candidate_identity);
    assert_eq!(std::fs::read(uncertain_path).unwrap(), uncertain_bytes);
    assert_eq!(identity(uncertain_path), uncertain_identity);
    assert_eq!(std::fs::read_dir(&records).unwrap().count(), 4);
    for (path, before) in bundle_paths.iter().zip(bundle_before) {
        assert_eq!((identity(path), std::fs::read(path).unwrap()), before);
    }
    assert!(!state.join("results").join(&candidate.job_id).exists());
    println!("catalog_temporary_sync modeled_errno=EIO temporary_bytes={} admission_acknowledged=false candidate=QUEUED_INTENT_sequence1 old_catalog=unchanged old_identity=retained candidate_identity=retained temporary_identity=retained prior_result=verified mutation=frozen inventory=refused both_retry_lookups=refused restart=refused scratch_created=false", uncertain_bytes.len());
}

// Initial job-record rename only: real temporary write/fsync/identity checks
// precede this one-shot modeled EIO; catalog publication has not been reached.
thread_local! {
    static FAIL_NEXT_INITIAL_RECORD_RENAME: Cell<bool> = const { Cell::new(false) };
}

pub(super) fn before_initial_record_rename() -> io::Result<()> {
    if FAIL_NEXT_INITIAL_RECORD_RENAME.with(|flag| flag.replace(false)) {
        Err(io::Error::from_raw_os_error(libc::EIO))
    } else {
        Ok(())
    }
}

struct InitialRecordRenameFailure;

impl InitialRecordRenameFailure {
    fn arm() -> Self {
        assert!(!FAIL_NEXT_TEMPORARY_SYNC.with(Cell::get));
        assert!(TERMINAL_METADATA_FAILURE.with(|pending| pending.get().is_none()));
        assert!(!FAIL_NEXT_CATALOG_TEMPORARY_SYNC.with(Cell::get));
        assert!(!FAIL_NEXT_INITIAL_RECORD_RENAME.with(|flag| flag.replace(true)));
        Self
    }

    fn pending(&self) -> bool {
        FAIL_NEXT_INITIAL_RECORD_RENAME.with(Cell::get)
    }
}

impl Drop for InitialRecordRenameFailure {
    fn drop(&mut self) {
        FAIL_NEXT_INITIAL_RECORD_RENAME.with(|flag| flag.set(false));
    }
}

#[test]
fn initial_record_rename_error_preserves_intent_temporary_and_refuses_restart() {
    use crate::scheduler::{Config, Scheduler};
    use std::os::unix::fs::{MetadataExt, PermissionsExt};

    let root = PathBuf::from(
        std::env::var_os("HEARTHRUN_ARTIFACT_TEST_ROOT")
            .expect("set HEARTHRUN_ARTIFACT_TEST_ROOT to the dedicated capped tmpfs"),
    );
    assert!(root.is_absolute() && root.canonicalize().unwrap() == root);
    let uid = rustix::process::geteuid().as_raw();
    let mount = open_root(&root, uid).unwrap();
    let space = fs::fstatvfs(&mount).unwrap();
    assert_ne!(uid, 0);
    assert_eq!(fs::fstatfs(&mount).unwrap().f_type as u64, 0x0102_1994);
    assert!((1..=128 * 1024 * 1024).contains(&(space.f_blocks * space.f_frsize)));
    let state = root.join(format!("initial-record-rename-{}", random_id().unwrap()));
    std::fs::DirBuilder::new()
        .mode(0o700)
        .create(&state)
        .unwrap();
    let mut store = Store::open(&state).unwrap();
    let publisher = Publisher::open(&state).unwrap();
    let prior = checkpoint(&mut store, &publisher, 'a', '1', b"prior verified bytes");
    store.write(&prior).unwrap();
    let submission = Submission {
        request_id: "2".repeat(32),
        profile_id: "example".into(),
        stage_id: "3".repeat(32),
        argv: vec!["empty".into()],
        wall_ms: 1000,
    };
    let candidate = JobRecord::intent(
        store.instance_id().into(),
        "b".repeat(32),
        &submission,
        "a".repeat(64),
        "a".repeat(64),
        "a".repeat(64),
        "b".repeat(64),
        "2026-01-01T00:00:00Z".into(),
    )
    .unwrap();
    let Request::Submit(prior_submission) =
        protocol::parse_request(prior.canonical_request.as_bytes()).unwrap()
    else {
        panic!("prior record is not a submission")
    };
    let records = state.join("records");
    let catalog_path = records.join(CATALOG_NAME);
    let candidate_path = records.join(format!("{}.json", candidate.job_id));
    let prior_path = records.join(format!("{}.json", prior.job_id));
    let identity = |path: &Path| {
        let info = path.symlink_metadata().unwrap();
        (info.dev(), info.ino())
    };
    let old_catalog = std::fs::read(&catalog_path).unwrap();
    let old_catalog_identity = identity(&catalog_path);
    let prior_bytes = std::fs::read(&prior_path).unwrap();
    let prior_identity = identity(&prior_path);
    let prior_result = state.join("results").join(&prior.job_id);
    let bundle_paths =
        ["result.json", "stdout.bin", "stderr.bin"].map(|name| prior_result.join(name));
    let bundle_before = bundle_paths
        .each_ref()
        .map(|path| (identity(path), std::fs::read(path).unwrap()));
    let assert_prior = || {
        assert_eq!(std::fs::read(&prior_path).unwrap(), prior_bytes);
        assert_eq!(identity(&prior_path), prior_identity);
        for (path, before) in bundle_paths.iter().zip(bundle_before.iter()) {
            assert_eq!(&(identity(path), std::fs::read(path).unwrap()), before);
        }
    };
    assert_eq!(store.records().unwrap(), vec![prior.clone()]);
    assert_eq!(store.lookup_request(&submission).unwrap(), None);
    assert_eq!(
        store.lookup_request(&prior_submission).unwrap(),
        Some(prior.clone())
    );
    assert_eq!(
        publisher
            .read_stream(
                &prior.job_id,
                prior.result_digest.as_deref().unwrap(),
                Stream::Stdout,
            )
            .unwrap(),
        b"prior verified bytes"
    );
    assert!(!candidate_path.exists());
    assert!(!state.join("results").join(&candidate.job_id).exists());
    assert_eq!(std::fs::read_dir(&records).unwrap().count(), 2);

    let fault = InitialRecordRenameFailure::arm();
    let outcome = store.write(&candidate);
    let pending = fault.pending();
    drop(fault);
    assert!(
        !pending,
        "actual Store initial-record rename injection was not reached"
    );
    let error = outcome.expect_err("failed initial record rename acknowledged Store admission");
    assert_eq!(error.kind, ErrorKind::IoUncertain);
    assert_eq!(
        error.message,
        "cannot publish new metadata without replacement"
    );
    assert_eq!(
        error.io_error().and_then(io::Error::raw_os_error),
        Some(libc::EIO)
    );
    assert!(store.is_frozen());
    assert!(!candidate_path.exists());
    assert_eq!(std::fs::read(&catalog_path).unwrap(), old_catalog);
    assert_eq!(identity(&catalog_path), old_catalog_identity);
    assert_prior();
    let temporary: Vec<_> = std::fs::read_dir(&records)
        .unwrap()
        .map(|entry| entry.unwrap().path())
        .filter(|path| {
            path.file_name()
                .unwrap()
                .to_string_lossy()
                .starts_with(".tmp-")
        })
        .collect();
    assert_eq!(temporary.len(), 1);
    let uncertain_path = &temporary[0];
    let info = uncertain_path.symlink_metadata().unwrap();
    assert!(
        info.is_file()
            && info.uid() == uid
            && info.nlink() == 1
            && info.permissions().mode() & 0o7777 == 0o600
    );
    let uncertain_identity = identity(uncertain_path);
    assert_ne!(uncertain_identity, old_catalog_identity);
    assert_ne!(uncertain_identity, prior_identity);
    let uncertain_bytes = std::fs::read(uncertain_path).unwrap();
    assert_eq!(info.len(), uncertain_bytes.len() as u64);
    assert_eq!(decode_record(&uncertain_bytes).unwrap(), candidate);
    assert_eq!(candidate.state, "QUEUED");
    assert_eq!(candidate.launch_stage, "INTENT");
    assert_eq!(candidate.sequence, 1);
    assert!(!candidate.cleanup_confirmed && candidate.result_digest.is_none());
    let named_catalog: serde_json::Value = serde_json::from_slice(&old_catalog).unwrap();
    assert_eq!(named_catalog["entries"].as_array().unwrap().len(), 1);
    assert_eq!(named_catalog["entries"][0]["job_id"], prior.job_id);
    let assert_refusal = |error: &StoreError| {
        assert_eq!(error.kind, ErrorKind::IoUncertain);
        assert_eq!(
            error.message,
            "unfinished metadata temporary requires offline recovery"
        );
    };
    assert_refusal(&store.records().unwrap_err());
    assert_refusal(&store.lookup_request(&submission).unwrap_err());
    assert_refusal(&store.lookup_request(&prior_submission).unwrap_err());
    let frozen = store.write(&candidate).unwrap_err();
    assert_eq!(frozen.kind, ErrorKind::IoUncertain);
    assert_eq!(
        frozen.message,
        "journal is frozen after an earlier persistence failure"
    );
    assert!(!candidate_path.exists());
    assert_eq!(std::fs::read(&catalog_path).unwrap(), old_catalog);
    assert_eq!(identity(&catalog_path), old_catalog_identity);
    assert_eq!(std::fs::read(uncertain_path).unwrap(), uncertain_bytes);
    assert_eq!(identity(uncertain_path), uncertain_identity);
    assert_eq!(std::fs::read_dir(&records).unwrap().count(), 3);
    assert_prior();
    assert_eq!(
        publisher
            .read_stream(
                &prior.job_id,
                prior.result_digest.as_deref().unwrap(),
                Stream::Stdout,
            )
            .unwrap(),
        b"prior verified bytes"
    );
    drop(publisher);
    drop(store);

    let refused = Store::open_with_directory_sync(&state, |_| {
        panic!("startup sync preceded uncertain initial record temporary refusal")
    })
    .err()
    .expect("restart accepted uncertain initial record temporary");
    assert_refusal(&refused);
    let refused = Scheduler::open(Config {
        state: state.clone(),
        root: None,
        launcher: state.join("never-launcher"),
        doctor: state.join("never-doctor"),
    })
    .err()
    .expect("scheduler opened uncertain initial record temporary");
    assert_refusal(
        refused
            .downcast_ref::<StoreError>()
            .expect("Store refusal did not precede doctor or recovery"),
    );
    assert!(!state.join("scratch").exists());
    assert!(!state.join("never-launcher").exists() && !state.join("never-doctor").exists());
    assert!(!candidate_path.exists());
    assert!(!state.join("results").join(&candidate.job_id).exists());
    assert_eq!(std::fs::read(&catalog_path).unwrap(), old_catalog);
    assert_eq!(identity(&catalog_path), old_catalog_identity);
    assert_eq!(std::fs::read(uncertain_path).unwrap(), uncertain_bytes);
    assert_eq!(identity(uncertain_path), uncertain_identity);
    assert_eq!(std::fs::read_dir(&records).unwrap().count(), 3);
    assert_prior();
    println!("initial_record_rename modeled_errno=EIO temporary_bytes={} admission_acknowledged=false candidate_name=absent candidate_temporary=QUEUED_INTENT_sequence1 old_catalog=unchanged old_identity=retained temporary_identity=retained prior_result=verified mutation=frozen inventory=refused both_retry_lookups=refused restart=refused scratch_created=false", uncertain_bytes.len());
}

// Initial job-record write and sync only. Store guards both call sites by
// previous=None and a valid job-record name; no catalog/instance/existing write
// can consume this one-shot thread-local fault.
#[derive(Clone, Copy, Eq, PartialEq)]
enum InitialRecordPersistenceFault {
    TemporaryWrite,
    TemporarySync,
}

impl InitialRecordPersistenceFault {
    fn diagnostic(self) -> &'static str {
        match self {
            Self::TemporaryWrite => "cannot write metadata temporary",
            Self::TemporarySync => "cannot sync metadata temporary",
        }
    }

    fn label(self) -> &'static str {
        match self {
            Self::TemporaryWrite => "initial_record_temporary_write_after_8_byte_prefix",
            Self::TemporarySync => "initial_record_temporary_sync_before_syscall",
        }
    }
}

thread_local! {
    static INITIAL_RECORD_PERSISTENCE_FAILURE: Cell<Option<InitialRecordPersistenceFault>> = const { Cell::new(None) };
}

fn consume_initial_record_persistence_fault(point: InitialRecordPersistenceFault) -> bool {
    INITIAL_RECORD_PERSISTENCE_FAILURE.with(|pending| {
        if pending.get() == Some(point) {
            pending.set(None);
            true
        } else {
            false
        }
    })
}

pub(super) fn before_initial_record_temporary_write(
    file: &mut std::fs::File,
    bytes: &[u8],
) -> io::Result<()> {
    if consume_initial_record_persistence_fault(InitialRecordPersistenceFault::TemporaryWrite) {
        // Eight real bytes, then modeled EIO; the ordinary full write is still
        // the only path when no fault is armed.
        assert!(bytes.len() > WRITE_PREFIX_BYTES);
        file.write_all(&bytes[..WRITE_PREFIX_BYTES])?;
        Err(io::Error::from_raw_os_error(libc::EIO))
    } else {
        Ok(())
    }
}

pub(super) fn before_initial_record_temporary_sync() -> io::Result<()> {
    if consume_initial_record_persistence_fault(InitialRecordPersistenceFault::TemporarySync) {
        Err(io::Error::from_raw_os_error(libc::EIO))
    } else {
        Ok(())
    }
}

struct InitialRecordPersistenceFailure;

impl InitialRecordPersistenceFailure {
    fn arm(point: InitialRecordPersistenceFault) -> Self {
        assert!(!FAIL_NEXT_TEMPORARY_SYNC.with(Cell::get));
        assert!(TERMINAL_METADATA_FAILURE.with(|pending| pending.get().is_none()));
        assert!(!FAIL_NEXT_CATALOG_TEMPORARY_SYNC.with(Cell::get));
        assert!(!FAIL_NEXT_INITIAL_RECORD_RENAME.with(Cell::get));
        assert!(INITIAL_RECORD_PERSISTENCE_FAILURE
            .with(|pending| pending.replace(Some(point)))
            .is_none());
        Self
    }

    fn pending(&self) -> bool {
        INITIAL_RECORD_PERSISTENCE_FAILURE.with(|pending| pending.get().is_some())
    }
}

impl Drop for InitialRecordPersistenceFailure {
    fn drop(&mut self) {
        INITIAL_RECORD_PERSISTENCE_FAILURE.with(|pending| pending.set(None));
    }
}

#[test]
fn initial_record_temporary_write_error_preserves_partial_evidence_and_refuses_restart() {
    observe_initial_record_persistence_error(InitialRecordPersistenceFault::TemporaryWrite);
}

#[test]
fn initial_record_temporary_sync_error_preserves_complete_evidence_and_refuses_restart() {
    observe_initial_record_persistence_error(InitialRecordPersistenceFault::TemporarySync);
}

fn observe_initial_record_persistence_error(point: InitialRecordPersistenceFault) {
    use crate::scheduler::{Config, Scheduler};
    use std::os::unix::fs::{MetadataExt, PermissionsExt};

    let root = PathBuf::from(
        std::env::var_os("HEARTHRUN_ARTIFACT_TEST_ROOT")
            .expect("set HEARTHRUN_ARTIFACT_TEST_ROOT to the dedicated capped tmpfs"),
    );
    assert!(root.is_absolute() && root.canonicalize().unwrap() == root);
    let uid = rustix::process::geteuid().as_raw();
    let mount = open_root(&root, uid).unwrap();
    let space = fs::fstatvfs(&mount).unwrap();
    assert_ne!(uid, 0);
    assert_eq!(fs::fstatfs(&mount).unwrap().f_type as u64, 0x0102_1994);
    assert!((1..=128 * 1024 * 1024).contains(&(space.f_blocks * space.f_frsize)));
    let state = root.join(format!(
        "initial-record-front-half-{}",
        random_id().unwrap()
    ));
    std::fs::DirBuilder::new()
        .mode(0o700)
        .create(&state)
        .unwrap();
    let mut store = Store::open(&state).unwrap();
    let publisher = Publisher::open(&state).unwrap();
    let prior = checkpoint(&mut store, &publisher, 'a', '1', b"prior verified bytes");
    store.write(&prior).unwrap();
    let submission = Submission {
        request_id: "2".repeat(32),
        profile_id: "example".into(),
        stage_id: "3".repeat(32),
        argv: vec!["empty".into()],
        wall_ms: 1000,
    };
    let candidate = JobRecord::intent(
        store.instance_id().into(),
        "b".repeat(32),
        &submission,
        "a".repeat(64),
        "a".repeat(64),
        "a".repeat(64),
        "b".repeat(64),
        "2026-01-01T00:00:00Z".into(),
    )
    .unwrap();
    let complete_bytes = serde_json::to_vec(&candidate).unwrap();
    assert!(complete_bytes.len() > WRITE_PREFIX_BYTES);
    assert!(complete_bytes.starts_with(b"{\"v\":1,\""));
    let Request::Submit(prior_submission) =
        protocol::parse_request(prior.canonical_request.as_bytes()).unwrap()
    else {
        panic!("prior record is not a submission")
    };
    let records = state.join("records");
    let catalog_path = records.join(CATALOG_NAME);
    let candidate_path = records.join(format!("{}.json", candidate.job_id));
    let prior_path = records.join(format!("{}.json", prior.job_id));
    let candidate_result_path = state.join("results").join(&candidate.job_id);
    let assert_candidate_absent = || {
        for path in [&candidate_path, &candidate_result_path] {
            assert_eq!(
                path.symlink_metadata().unwrap_err().kind(),
                io::ErrorKind::NotFound
            );
        }
    };
    let identity = |path: &Path| {
        let info = path.symlink_metadata().unwrap();
        (info.dev(), info.ino())
    };
    let old_catalog = std::fs::read(&catalog_path).unwrap();
    let old_catalog_identity = identity(&catalog_path);
    let prior_bytes = std::fs::read(&prior_path).unwrap();
    let prior_identity = identity(&prior_path);
    let prior_result = state.join("results").join(&prior.job_id);
    let bundle_paths =
        ["result.json", "stdout.bin", "stderr.bin"].map(|name| prior_result.join(name));
    let bundle_before = bundle_paths
        .each_ref()
        .map(|path| (identity(path), std::fs::read(path).unwrap()));
    let assert_prior = || {
        assert_eq!(std::fs::read(&prior_path).unwrap(), prior_bytes);
        assert_eq!(identity(&prior_path), prior_identity);
        for (path, before) in bundle_paths.iter().zip(bundle_before.iter()) {
            assert_eq!(&(identity(path), std::fs::read(path).unwrap()), before);
        }
    };
    assert_eq!(store.records().unwrap(), vec![prior.clone()]);
    assert_eq!(store.lookup_request(&submission).unwrap(), None);
    assert_eq!(
        store.lookup_request(&prior_submission).unwrap(),
        Some(prior.clone())
    );
    assert_eq!(
        publisher
            .read_stream(
                &prior.job_id,
                prior.result_digest.as_deref().unwrap(),
                Stream::Stdout,
            )
            .unwrap(),
        b"prior verified bytes"
    );
    assert_candidate_absent();
    assert_eq!(std::fs::read_dir(&records).unwrap().count(), 2);

    let fault = InitialRecordPersistenceFailure::arm(point);
    let outcome = store.write(&candidate);
    let pending = fault.pending();
    drop(fault);
    assert!(
        !pending,
        "actual Store initial-record persistence injection was not reached"
    );
    let error =
        outcome.expect_err("failed initial record persistence acknowledged Store admission");
    assert_eq!(error.kind, ErrorKind::IoUncertain);
    assert_eq!(error.message, point.diagnostic());
    assert_eq!(
        error.io_error().and_then(io::Error::raw_os_error),
        Some(libc::EIO)
    );
    assert!(store.is_frozen());
    assert_candidate_absent();
    assert_eq!(std::fs::read(&catalog_path).unwrap(), old_catalog);
    assert_eq!(identity(&catalog_path), old_catalog_identity);
    assert_prior();
    let temporary: Vec<_> = std::fs::read_dir(&records)
        .unwrap()
        .map(|entry| entry.unwrap().path())
        .filter(|path| {
            path.file_name()
                .unwrap()
                .to_string_lossy()
                .starts_with(".tmp-")
        })
        .collect();
    assert_eq!(temporary.len(), 1);
    let uncertain_path = &temporary[0];
    let info = uncertain_path.symlink_metadata().unwrap();
    assert!(
        info.is_file()
            && info.uid() == uid
            && info.nlink() == 1
            && info.permissions().mode() & 0o7777 == 0o600
    );
    let uncertain_identity = identity(uncertain_path);
    assert_ne!(uncertain_identity, old_catalog_identity);
    assert_ne!(uncertain_identity, prior_identity);
    let uncertain_bytes = std::fs::read(uncertain_path).unwrap();
    assert_eq!(info.len(), uncertain_bytes.len() as u64);
    match point {
        InitialRecordPersistenceFault::TemporaryWrite => {
            assert_eq!(uncertain_bytes.as_slice(), b"{\"v\":1,\"");
            assert_eq!(uncertain_bytes.len(), WRITE_PREFIX_BYTES);
            assert!(decode_record(&uncertain_bytes).is_err());
        }
        InitialRecordPersistenceFault::TemporarySync => {
            assert_eq!(uncertain_bytes, complete_bytes);
            assert_eq!(decode_record(&uncertain_bytes).unwrap(), candidate);
        }
    }
    assert_eq!(candidate.state, "QUEUED");
    assert_eq!(candidate.launch_stage, "INTENT");
    assert_eq!(candidate.sequence, 1);
    assert!(!candidate.cleanup_confirmed && candidate.result_digest.is_none());
    let named_catalog: serde_json::Value = serde_json::from_slice(&old_catalog).unwrap();
    assert_eq!(named_catalog["entries"].as_array().unwrap().len(), 1);
    assert_eq!(named_catalog["entries"][0]["job_id"], prior.job_id);
    let assert_refusal = |error: &StoreError| {
        assert_eq!(error.kind, ErrorKind::IoUncertain);
        assert_eq!(
            error.message,
            "unfinished metadata temporary requires offline recovery"
        );
    };
    assert_refusal(&store.records().unwrap_err());
    assert_refusal(&store.lookup_request(&submission).unwrap_err());
    assert_refusal(&store.lookup_request(&prior_submission).unwrap_err());
    let frozen = store.write(&candidate).unwrap_err();
    assert_eq!(frozen.kind, ErrorKind::IoUncertain);
    assert_eq!(
        frozen.message,
        "journal is frozen after an earlier persistence failure"
    );
    assert_candidate_absent();
    assert_eq!(std::fs::read(&catalog_path).unwrap(), old_catalog);
    assert_eq!(identity(&catalog_path), old_catalog_identity);
    assert_eq!(std::fs::read(uncertain_path).unwrap(), uncertain_bytes);
    assert_eq!(identity(uncertain_path), uncertain_identity);
    assert_eq!(std::fs::read_dir(&records).unwrap().count(), 3);
    assert_prior();
    assert_eq!(
        publisher
            .read_stream(
                &prior.job_id,
                prior.result_digest.as_deref().unwrap(),
                Stream::Stdout,
            )
            .unwrap(),
        b"prior verified bytes"
    );
    drop(publisher);
    drop(store);

    let refused = Store::open_with_directory_sync(&state, |_| {
        panic!("startup sync preceded uncertain initial record temporary refusal")
    })
    .err()
    .expect("restart accepted uncertain initial record temporary");
    assert_refusal(&refused);
    let refused = Scheduler::open(Config {
        state: state.clone(),
        root: None,
        launcher: state.join("never-launcher"),
        doctor: state.join("never-doctor"),
    })
    .err()
    .expect("scheduler opened uncertain initial record temporary");
    assert_refusal(
        refused
            .downcast_ref::<StoreError>()
            .expect("Store refusal did not precede doctor or recovery"),
    );
    assert!(!state.join("scratch").exists());
    assert!(!state.join("never-launcher").exists() && !state.join("never-doctor").exists());
    assert_candidate_absent();
    assert_eq!(std::fs::read(&catalog_path).unwrap(), old_catalog);
    assert_eq!(identity(&catalog_path), old_catalog_identity);
    assert_eq!(std::fs::read(uncertain_path).unwrap(), uncertain_bytes);
    assert_eq!(identity(uncertain_path), uncertain_identity);
    assert_eq!(std::fs::read_dir(&records).unwrap().count(), 3);
    assert_prior();
    let reopened_publisher = Publisher::open(&state).unwrap();
    assert_eq!(
        reopened_publisher
            .read_stream(
                &prior.job_id,
                prior.result_digest.as_deref().unwrap(),
                Stream::Stdout
            )
            .unwrap(),
        b"prior verified bytes"
    );
    assert_prior();
    println!("initial_record_persistence_fault={} modeled_errno=EIO temporary_bytes={} complete_intent_bytes={} admission_acknowledged=false candidate_name=absent old_catalog=unchanged old_identity=retained temporary_identity=retained prior_result=verified mutation=frozen inventory=refused both_retry_lookups=refused restart=refused scratch_created=false", point.label(), uncertain_bytes.len(), complete_bytes.len());
}

// Existing directory-sync seam only. Each EIO follows an actual ordinary
// rename; these tests do not arm any other hook or execute a guest.
#[test]
fn initial_record_directory_sync_error_preserves_unindexed_intent_and_refuses_restart() {
    observe_admission_directory_sync_error(1);
}

#[test]
fn retry_catalog_directory_sync_error_withholds_ack_until_successful_startup_sync() {
    observe_admission_directory_sync_error(2);
}

fn observe_admission_directory_sync_error(fail_at: usize) {
    use crate::scheduler::{Config, Scheduler};
    use std::os::unix::fs::{MetadataExt, PermissionsExt};

    assert!(matches!(fail_at, 1 | 2));
    assert!(!FAIL_NEXT_TEMPORARY_SYNC.with(Cell::get));
    assert!(TERMINAL_METADATA_FAILURE.with(|pending| pending.get().is_none()));
    assert!(!FAIL_NEXT_CATALOG_TEMPORARY_SYNC.with(Cell::get));
    assert!(!FAIL_NEXT_INITIAL_RECORD_RENAME.with(Cell::get));
    let root = PathBuf::from(
        std::env::var_os("HEARTHRUN_ARTIFACT_TEST_ROOT")
            .expect("set HEARTHRUN_ARTIFACT_TEST_ROOT to the dedicated capped tmpfs"),
    );
    assert!(root.is_absolute() && root.canonicalize().unwrap() == root);
    let uid = rustix::process::geteuid().as_raw();
    let mount = open_root(&root, uid).unwrap();
    let space = fs::fstatvfs(&mount).unwrap();
    assert_ne!(uid, 0);
    assert_eq!(fs::fstatfs(&mount).unwrap().f_type as u64, 0x0102_1994);
    assert!((1..=128 * 1024 * 1024).contains(&(space.f_blocks * space.f_frsize)));
    let state = root.join(format!(
        "admission-dir-sync-{fail_at}-{}",
        random_id().unwrap()
    ));
    std::fs::DirBuilder::new()
        .mode(0o700)
        .create(&state)
        .unwrap();
    let mut store = Store::open(&state).unwrap();
    let publisher = Publisher::open(&state).unwrap();
    let prior = checkpoint(&mut store, &publisher, 'a', '1', b"prior verified bytes");
    store.write(&prior).unwrap();
    assert_eq!(
        publisher
            .read_stream(
                &prior.job_id,
                prior.result_digest.as_deref().unwrap(),
                Stream::Stdout,
            )
            .unwrap(),
        b"prior verified bytes"
    );
    let submission = Submission {
        request_id: "2".repeat(32),
        profile_id: "example".into(),
        stage_id: "3".repeat(32),
        argv: vec!["empty".into()],
        wall_ms: 1000,
    };
    let candidate = JobRecord::intent(
        store.instance_id().into(),
        "b".repeat(32),
        &submission,
        "a".repeat(64),
        "a".repeat(64),
        "a".repeat(64),
        "b".repeat(64),
        "2026-01-01T00:00:00Z".into(),
    )
    .unwrap();
    let identity = |path: &Path| {
        let info = path.symlink_metadata().unwrap();
        (info.dev(), info.ino())
    };
    let assert_missing = |path: &Path| {
        assert_eq!(
            path.symlink_metadata().unwrap_err().raw_os_error(),
            Some(libc::ENOENT)
        );
    };
    let records = state.join("records");
    let records_identity = identity(&records);
    let catalog_path = records.join(CATALOG_NAME);
    let prior_path = records.join(format!("{}.json", prior.job_id));
    let candidate_path = records.join(format!("{}.json", candidate.job_id));
    let old_catalog = std::fs::read(&catalog_path).unwrap();
    let old_catalog_identity = identity(&catalog_path);
    let prior_bytes = std::fs::read(&prior_path).unwrap();
    let prior_identity = identity(&prior_path);
    let bundle_paths = ["result.json", "stdout.bin", "stderr.bin"]
        .map(|name| state.join("results").join(&prior.job_id).join(name));
    let bundle_before = bundle_paths
        .each_ref()
        .map(|path| (identity(path), std::fs::read(path).unwrap()));
    let expected_entries = json!([
        {"job_id": prior.job_id, "request_id": prior.request_id,
         "canonical_request_sha256": prior.canonical_request_sha256},
        {"job_id": candidate.job_id, "request_id": candidate.request_id,
         "canonical_request_sha256": candidate.canonical_request_sha256}
    ]);
    let old_value: serde_json::Value = serde_json::from_slice(&old_catalog).unwrap();
    assert_eq!(
        old_value,
        json!({"v": 1, "instance_id": store.instance_id(),
               "entries": [expected_entries[0].clone()]})
    );
    let expected_catalog = json!({"v": 1, "instance_id": store.instance_id(),
                                  "entries": expected_entries});
    let assert_no_temporary = || {
        assert!(!std::fs::read_dir(&records).unwrap().any(|entry| entry
            .unwrap()
            .file_name()
            .to_string_lossy()
            .starts_with(".tmp-")));
    };
    let Request::Submit(prior_submission) =
        protocol::parse_request(prior.canonical_request.as_bytes()).unwrap()
    else {
        panic!("prior record is not a submission")
    };
    assert_eq!(store.records().unwrap(), vec![prior.clone()]);
    assert_eq!(
        store.lookup_request(&prior_submission).unwrap(),
        Some(prior.clone())
    );
    assert_eq!(store.lookup_request(&submission).unwrap(), None);
    assert!(!store.is_frozen());
    assert_missing(&candidate_path);
    assert_missing(&state.join("results").join(&candidate.job_id));
    assert_missing(&state.join("scratch"));
    assert_missing(&state.join("never-launcher"));
    assert_missing(&state.join("never-doctor"));
    assert_eq!(std::fs::read_dir(&records).unwrap().count(), 2);
    assert_no_temporary();
    println!("admission_directory_sync preflight fail_at={fail_at} prior_store_write=acknowledged prior_result=verified candidate_write=not_attempted candidate_name=absent candidate_retry=absent candidate_result=absent metadata_temporary=absent scratch=absent launcher=absent doctor=absent");

    let mut calls = 0;
    let outcome = store.write_with_directory_sync(&candidate, |fd| {
        calls += 1;
        assert!(calls <= fail_at, "unexpected extra publication sync");
        let stat = fs::fstat(fd).unwrap();
        assert_eq!((stat.st_dev, stat.st_ino), records_identity);
        // This callback is after real NOREPLACE, not a replacement for it.
        assert_eq!(
            decode_record(&std::fs::read(&candidate_path).unwrap()).unwrap(),
            candidate
        );
        assert_eq!(std::fs::read_dir(&records).unwrap().count(), 3);
        assert_no_temporary();
        if calls == 1 {
            assert_eq!(std::fs::read(&catalog_path).unwrap(), old_catalog);
            assert_eq!(identity(&catalog_path), old_catalog_identity);
        } else {
            // The second callback is after actual retry-catalog replacement.
            assert_ne!(identity(&catalog_path), old_catalog_identity);
            let value: serde_json::Value =
                serde_json::from_slice(&std::fs::read(&catalog_path).unwrap()).unwrap();
            assert_eq!(value, expected_catalog);
        }
        if calls == fail_at {
            Err(rustix::io::Errno::IO)
        } else {
            // Second-point case must really sync the initial name first.
            fs::fsync(fd)
        }
    });
    assert_eq!(
        calls, fail_at,
        "actual Store directory-sync seam not reached"
    );
    let error = outcome.expect_err("failed directory sync acknowledged a new Store admission");
    assert_eq!(error.kind, ErrorKind::IoUncertain);
    assert_eq!(error.message, "cannot sync published metadata directory");
    assert_eq!(
        error.io_error().and_then(io::Error::raw_os_error),
        Some(libc::EIO)
    );
    assert!(store.is_frozen());
    let candidate_bytes = std::fs::read(&candidate_path).unwrap();
    let candidate_identity = identity(&candidate_path);
    let info = candidate_path.symlink_metadata().unwrap();
    assert!(
        info.is_file()
            && info.uid() == uid
            && info.nlink() == 1
            && info.permissions().mode() & 0o7777 == 0o600
    );
    assert_eq!(decode_record(&candidate_bytes).unwrap(), candidate);
    assert_eq!(candidate.state, "QUEUED");
    assert_eq!(candidate.launch_stage, "INTENT");
    assert_eq!(candidate.sequence, 1);
    assert!(candidate.started_monotonic_ns.is_none() && candidate.observed_exit.is_none());
    assert!(!candidate.cleanup_confirmed && candidate.result_digest.is_none());
    assert_eq!(candidate.recovery(), Recovery::UnlaunchedInterrupted);
    assert_no_temporary();
    let assert_unindexed = |error: &StoreError| {
        assert_eq!(error.kind, ErrorKind::IoUncertain);
        assert_eq!(
            error.message,
            "unindexed durable intent requires offline reconciliation"
        );
    };
    let catalog_after = std::fs::read(&catalog_path).unwrap();
    let catalog_after_identity = identity(&catalog_path);
    if fail_at == 1 {
        assert_eq!(catalog_after, old_catalog);
        assert_eq!(catalog_after_identity, old_catalog_identity);
        assert_unindexed(&store.records().unwrap_err());
        assert_unindexed(&store.lookup_request(&submission).unwrap_err());
        assert_unindexed(&store.lookup_request(&prior_submission).unwrap_err());
    } else {
        assert_ne!(catalog_after_identity, old_catalog_identity);
        assert_eq!(
            serde_json::from_slice::<serde_json::Value>(&catalog_after).unwrap(),
            expected_catalog
        );
        assert_eq!(
            store.records().unwrap(),
            vec![prior.clone(), candidate.clone()]
        );
        assert_eq!(
            store.lookup_request(&submission).unwrap(),
            Some(candidate.clone())
        );
        assert_eq!(
            store.lookup_request(&prior_submission).unwrap(),
            Some(prior.clone())
        );
        assert!(
            store.is_frozen(),
            "consistent reads cleared failed-write latch"
        );
    }
    let frozen = store.write(&candidate).unwrap_err();
    assert_eq!(frozen.kind, ErrorKind::IoUncertain);
    assert_eq!(
        frozen.message,
        "journal is frozen after an earlier persistence failure"
    );
    assert_eq!(
        publisher
            .read_stream(
                &prior.job_id,
                prior.result_digest.as_deref().unwrap(),
                Stream::Stdout,
            )
            .unwrap(),
        b"prior verified bytes"
    );
    drop(publisher);
    drop(store);

    if fail_at == 1 {
        let refused = Store::open_with_directory_sync(&state, |_| {
            panic!("startup sync preceded unindexed intent refusal")
        })
        .err()
        .expect("restart accepted unindexed intent");
        assert_unindexed(&refused);
        let refused = Scheduler::open(Config {
            state: state.clone(),
            root: None,
            launcher: state.join("never-launcher"),
            doctor: state.join("never-doctor"),
        })
        .err()
        .expect("scheduler opened unindexed intent");
        assert_unindexed(
            refused
                .downcast_ref::<StoreError>()
                .expect("Store refusal did not precede doctor or recovery"),
        );
        println!("admission_directory_sync fail_at=1 modeled_errno=EIO admission_acknowledged=false candidate=named_unindexed_intent catalog=prior_only mutation=frozen inventory=refused both_retry_lookups=refused restart=refused startup_sync=not_reached candidate_execution=not_run");
    } else {
        let directories = [identity(&records), identity(&state)];
        let diagnostics = [
            "cannot sync recovered records directory",
            "cannot sync recovered state root",
        ];
        for (index, diagnostic) in diagnostics.iter().enumerate() {
            let mut calls = 0;
            let refused = Store::open_with_directory_sync(&state, |fd| {
                let stat = fs::fstat(fd).unwrap();
                assert_eq!((stat.st_dev, stat.st_ino), directories[calls]);
                calls += 1;
                if calls == index + 1 {
                    Err(rustix::io::Errno::IO)
                } else {
                    fs::fsync(fd)
                }
            })
            .err()
            .expect("startup accepted consistent names without required resync");
            assert_eq!(refused.kind, ErrorKind::IoUncertain);
            assert_eq!(refused.message, *diagnostic);
            assert_eq!(
                refused.io_error().and_then(io::Error::raw_os_error),
                Some(libc::EIO)
            );
            assert_eq!(calls, index + 1);
        }
        let mut startup_syncs = 0;
        let reopened = Store::open_with_directory_sync(&state, |fd| {
            let stat = fs::fstat(fd).unwrap();
            assert_eq!((stat.st_dev, stat.st_ino), directories[startup_syncs]);
            startup_syncs += 1;
            fs::fsync(fd)
        })
        .unwrap();
        assert_eq!(startup_syncs, 2);
        assert!(!reopened.is_frozen());
        assert_eq!(
            reopened.records().unwrap(),
            vec![prior.clone(), candidate.clone()]
        );
        assert_eq!(
            reopened.lookup_request(&submission).unwrap(),
            Some(candidate.clone())
        );
        assert_eq!(
            reopened.lookup_request(&prior_submission).unwrap(),
            Some(prior.clone())
        );
        assert_eq!(candidate.recovery(), Recovery::UnlaunchedInterrupted);
        drop(reopened);
        println!("admission_directory_sync fail_at=2 modeled_errno=EIO initial_name_sync=real admission_acknowledged=false candidate=named_queued_intent catalog=consistent mutation=frozen retry_identity=readable startup_sync_failures=refused later_startup_sync=verified candidate_recovery=unlaunched_interrupted candidate_execution=not_run");
    }
    let publisher = Publisher::open(&state).unwrap();
    assert_eq!(
        publisher
            .read_stream(
                &prior.job_id,
                prior.result_digest.as_deref().unwrap(),
                Stream::Stdout,
            )
            .unwrap(),
        b"prior verified bytes"
    );
    assert_eq!(std::fs::read(&prior_path).unwrap(), prior_bytes);
    assert_eq!(identity(&prior_path), prior_identity);
    assert_eq!(std::fs::read(&candidate_path).unwrap(), candidate_bytes);
    assert_eq!(identity(&candidate_path), candidate_identity);
    assert_eq!(std::fs::read(&catalog_path).unwrap(), catalog_after);
    assert_eq!(identity(&catalog_path), catalog_after_identity);
    for (path, before) in bundle_paths.iter().zip(bundle_before) {
        assert_eq!((identity(path), std::fs::read(path).unwrap()), before);
    }
    assert_eq!(std::fs::read_dir(&records).unwrap().count(), 3);
    assert_no_temporary();
    assert_missing(&state.join("results").join(&candidate.job_id));
    assert_missing(&state.join("scratch"));
    assert_missing(&state.join("never-launcher"));
    assert_missing(&state.join("never-doctor"));
    println!("admission_directory_sync preserved fail_at={fail_at} prior_record=byte_inode_identical prior_bundle=byte_inode_identical prior_result=verified candidate_record=byte_inode_identical named_catalog=byte_inode_identical metadata_temporary=absent candidate_result=absent scratch=absent launcher=absent doctor=absent guest_executions_credited=0");
}

// Retry-catalog replacement only. Store guards BOTH call sites by
// final_name == CATALOG_NAME and previous.is_some(). No guest is executed.
#[derive(Clone, Copy, Eq, PartialEq)]
enum CatalogWriteRenameFault {
    TemporaryWrite,
    ReplacementRename,
}

impl CatalogWriteRenameFault {
    fn diagnostic(self) -> &'static str {
        match self {
            Self::TemporaryWrite => "cannot write metadata temporary",
            Self::ReplacementRename => "cannot atomically replace metadata",
        }
    }

    fn label(self) -> &'static str {
        match self {
            Self::TemporaryWrite => "catalog_temporary_write_after_8_byte_prefix",
            Self::ReplacementRename => "catalog_replacement_rename_before_syscall",
        }
    }
}

thread_local! {
    static CATALOG_WRITE_RENAME_FAILURE: Cell<Option<CatalogWriteRenameFault>> = const { Cell::new(None) };
}

fn consume_catalog_write_rename_fault(point: CatalogWriteRenameFault) -> bool {
    CATALOG_WRITE_RENAME_FAILURE.with(|pending| {
        if pending.get() == Some(point) {
            pending.set(None);
            true
        } else {
            false
        }
    })
}

pub(super) fn before_catalog_temporary_write(
    file: &mut std::fs::File,
    bytes: &[u8],
) -> io::Result<()> {
    if consume_catalog_write_rename_fault(CatalogWriteRenameFault::TemporaryWrite) {
        assert!(bytes.len() > WRITE_PREFIX_BYTES);
        file.write_all(&bytes[..WRITE_PREFIX_BYTES])?;
        Err(io::Error::from_raw_os_error(libc::EIO))
    } else {
        Ok(())
    }
}

pub(super) fn before_catalog_replacement_rename() -> io::Result<()> {
    if consume_catalog_write_rename_fault(CatalogWriteRenameFault::ReplacementRename) {
        Err(io::Error::from_raw_os_error(libc::EIO))
    } else {
        Ok(())
    }
}

struct CatalogWriteRenameFailure;

impl CatalogWriteRenameFailure {
    fn arm(point: CatalogWriteRenameFault) -> Self {
        assert!(!FAIL_NEXT_TEMPORARY_SYNC.with(Cell::get));
        assert!(TERMINAL_METADATA_FAILURE.with(|pending| pending.get().is_none()));
        assert!(!FAIL_NEXT_CATALOG_TEMPORARY_SYNC.with(Cell::get));
        assert!(!FAIL_NEXT_INITIAL_RECORD_RENAME.with(Cell::get));
        assert!(INITIAL_RECORD_PERSISTENCE_FAILURE.with(|pending| pending.get().is_none()));
        assert!(CATALOG_WRITE_RENAME_FAILURE
            .with(|pending| pending.replace(Some(point)))
            .is_none());
        Self
    }

    fn pending(&self) -> bool {
        CATALOG_WRITE_RENAME_FAILURE.with(|pending| pending.get().is_some())
    }
}

impl Drop for CatalogWriteRenameFailure {
    fn drop(&mut self) {
        CATALOG_WRITE_RENAME_FAILURE.with(|pending| pending.set(None));
    }
}

#[test]
fn catalog_temporary_write_error_preserves_partial_evidence_and_refuses_restart() {
    observe_catalog_write_rename_error(CatalogWriteRenameFault::TemporaryWrite);
}

#[test]
fn catalog_replacement_rename_error_preserves_synced_evidence_and_refuses_restart() {
    observe_catalog_write_rename_error(CatalogWriteRenameFault::ReplacementRename);
}

fn observe_catalog_write_rename_error(point: CatalogWriteRenameFault) {
    use crate::scheduler::{Config, Scheduler};
    use std::os::unix::fs::{MetadataExt, PermissionsExt};

    let root = PathBuf::from(
        std::env::var_os("HEARTHRUN_ARTIFACT_TEST_ROOT")
            .expect("set HEARTHRUN_ARTIFACT_TEST_ROOT to the dedicated capped tmpfs"),
    );
    assert!(root.is_absolute() && root.canonicalize().unwrap() == root);
    let uid = rustix::process::geteuid().as_raw();
    let mount = open_root(&root, uid).unwrap();
    let space = fs::fstatvfs(&mount).unwrap();
    assert_ne!(uid, 0);
    assert_eq!(fs::fstatfs(&mount).unwrap().f_type as u64, 0x0102_1994);
    assert!((1..=128 * 1024 * 1024).contains(&(space.f_blocks * space.f_frsize)));
    let state = root.join(format!(
        "catalog-write-rename-{}-{}",
        point.label(),
        random_id().unwrap()
    ));
    std::fs::DirBuilder::new()
        .mode(0o700)
        .create(&state)
        .unwrap();
    let mut store = Store::open(&state).unwrap();
    let publisher = Publisher::open(&state).unwrap();
    let prior = checkpoint(&mut store, &publisher, 'a', '1', b"prior verified bytes");
    store.write(&prior).unwrap();
    assert_eq!(
        publisher
            .read_stream(
                &prior.job_id,
                prior.result_digest.as_deref().unwrap(),
                Stream::Stdout,
            )
            .unwrap(),
        b"prior verified bytes"
    );
    let submission = Submission {
        request_id: "2".repeat(32),
        profile_id: "example".into(),
        stage_id: "3".repeat(32),
        argv: vec!["empty".into()],
        wall_ms: 1000,
    };
    let candidate = JobRecord::intent(
        store.instance_id().into(),
        "b".repeat(32),
        &submission,
        "a".repeat(64),
        "a".repeat(64),
        "a".repeat(64),
        "b".repeat(64),
        "2026-01-01T00:00:00Z".into(),
    )
    .unwrap();
    let records = state.join("records");
    let catalog_path = records.join(CATALOG_NAME);
    let candidate_path = records.join(format!("{}.json", candidate.job_id));
    let prior_path = records.join(format!("{}.json", prior.job_id));
    let old_catalog = std::fs::read(&catalog_path).unwrap();
    let identity = |path: &Path| {
        let info = path.symlink_metadata().unwrap();
        (info.dev(), info.ino())
    };
    let assert_missing = |path: &Path| {
        assert_eq!(
            path.symlink_metadata().unwrap_err().raw_os_error(),
            Some(libc::ENOENT)
        );
    };
    let records_identity = identity(&records);
    let old_catalog_identity = identity(&catalog_path);
    let prior_identity = identity(&prior_path);
    let prior_bytes = std::fs::read(&prior_path).unwrap();
    let prior_result = state.join("results").join(&prior.job_id);
    let bundle_paths =
        ["result.json", "stdout.bin", "stderr.bin"].map(|name| prior_result.join(name));
    let bundle_before = bundle_paths
        .each_ref()
        .map(|path| (identity(path), std::fs::read(path).unwrap()));
    let expected_old_catalog = format!(
        "{{\"v\":1,\"instance_id\":\"{}\",\"entries\":[{{\"job_id\":\"{}\",\"request_id\":\"{}\",\"canonical_request_sha256\":\"{}\"}}]}}",
        store.instance_id(), prior.job_id, prior.request_id, prior.canonical_request_sha256,
    );
    assert_eq!(old_catalog, expected_old_catalog.as_bytes());
    let Request::Submit(prior_submission) =
        protocol::parse_request(prior.canonical_request.as_bytes()).unwrap()
    else {
        panic!("prior record is not a submission")
    };
    assert_eq!(
        store.lookup_request(&prior_submission).unwrap(),
        Some(prior.clone())
    );
    assert!(!store.is_frozen());
    assert_eq!(store.records().unwrap(), vec![prior.clone()]);
    assert_eq!(store.lookup_request(&submission).unwrap(), None);
    assert_missing(&candidate_path);
    assert_missing(&state.join("results").join(&candidate.job_id));
    assert_missing(&state.join("scratch"));
    assert_missing(&state.join("never-launcher"));
    assert_missing(&state.join("never-doctor"));
    assert_eq!(std::fs::read_dir(&records).unwrap().count(), 2);

    println!("catalog_write_rename preflight point={} prior_store_write=acknowledged prior_result=verified old_catalog=exact_prior_only candidate_write=not_attempted candidate_name=absent candidate_retry=absent candidate_result=absent metadata_temporary=absent scratch=absent launcher=absent doctor=absent", point.label());
    let fault = CatalogWriteRenameFailure::arm(point);
    let mut initial_record_syncs = 0;
    let outcome = store.write_with_directory_sync(&candidate, |fd| {
        initial_record_syncs += 1;
        assert!(
            initial_record_syncs <= 2,
            "unexpected extra publication sync"
        );
        let stat = fs::fstat(fd).unwrap();
        assert_eq!((stat.st_dev, stat.st_ino), records_identity);
        if initial_record_syncs == 1 {
            assert_eq!(
                decode_record(&std::fs::read(&candidate_path).unwrap()).unwrap(),
                candidate
            );
            assert_eq!(std::fs::read(&catalog_path).unwrap(), old_catalog);
            assert_eq!(identity(&catalog_path), old_catalog_identity);
        }
        fs::fsync(fd)
    });
    let pending = fault.pending();
    drop(fault);
    assert!(
        !pending,
        "actual Store retry-catalog write/rename injection was not reached"
    );
    assert_eq!(
        initial_record_syncs, 1,
        "lawful initial record directory sync did not complete"
    );
    let error =
        outcome.expect_err("failed retry-catalog persistence acknowledged a new Store admission");
    assert_eq!(error.kind, ErrorKind::IoUncertain);
    assert_eq!(error.message, point.diagnostic());
    assert_eq!(
        error.io_error().and_then(io::Error::raw_os_error),
        Some(libc::EIO)
    );
    assert!(store.is_frozen());
    assert_eq!(std::fs::read(&catalog_path).unwrap(), old_catalog);
    assert_eq!(identity(&catalog_path), old_catalog_identity);
    let candidate_bytes = std::fs::read(&candidate_path).unwrap();
    assert_eq!(decode_record(&candidate_bytes).unwrap(), candidate);
    assert_eq!(candidate.state, "QUEUED");
    assert_eq!(candidate.launch_stage, "INTENT");
    assert_eq!(candidate.sequence, 1);
    assert!(!candidate.cleanup_confirmed && candidate.result_digest.is_none());
    assert_missing(&state.join("results").join(&candidate.job_id));
    let candidate_identity = identity(&candidate_path);
    let temporary: Vec<_> = std::fs::read_dir(&records)
        .unwrap()
        .map(|entry| entry.unwrap().path())
        .filter(|path| {
            path.file_name()
                .unwrap()
                .to_string_lossy()
                .starts_with(".tmp-")
        })
        .collect();
    assert_eq!(temporary.len(), 1);
    let uncertain_path = &temporary[0];
    let info = uncertain_path.symlink_metadata().unwrap();
    assert!(
        info.is_file()
            && info.uid() == uid
            && info.nlink() == 1
            && info.permissions().mode() & 0o7777 == 0o600
    );
    let uncertain_identity = identity(uncertain_path);
    assert_ne!(uncertain_identity, old_catalog_identity);
    assert_ne!(uncertain_identity, candidate_identity);
    let uncertain_bytes = std::fs::read(uncertain_path).unwrap();
    // Independent explicit catalog schema/order oracle, not production encoding.
    let expected_catalog = format!(
        "{{\"v\":1,\"instance_id\":\"{}\",\"entries\":[{{\"job_id\":\"{}\",\"request_id\":\"{}\",\"canonical_request_sha256\":\"{}\"}},{{\"job_id\":\"{}\",\"request_id\":\"{}\",\"canonical_request_sha256\":\"{}\"}}]}}",
        store.instance_id(),
        prior.job_id,
        prior.request_id,
        prior.canonical_request_sha256,
        candidate.job_id,
        candidate.request_id,
        candidate.canonical_request_sha256,
    );
    match point {
        CatalogWriteRenameFault::TemporaryWrite => {
            assert_eq!(uncertain_bytes.as_slice(), b"{\"v\":1,\"");
            assert_eq!(info.len(), 8);
            assert!(serde_json::from_slice::<serde_json::Value>(&uncertain_bytes).is_err());
        }
        CatalogWriteRenameFault::ReplacementRename => {
            assert_eq!(uncertain_bytes, expected_catalog.as_bytes());
            assert_eq!(info.len(), expected_catalog.len() as u64);
            let replacement: serde_json::Value = serde_json::from_slice(&uncertain_bytes).unwrap();
            assert_eq!(replacement["entries"].as_array().unwrap().len(), 2);
            assert_eq!(replacement["entries"][0]["job_id"], prior.job_id);
            assert_eq!(replacement["entries"][1]["job_id"], candidate.job_id);
        }
    }
    let named_catalog: serde_json::Value = serde_json::from_slice(&old_catalog).unwrap();
    assert_eq!(named_catalog["entries"].as_array().unwrap().len(), 1);
    assert_eq!(named_catalog["entries"][0]["job_id"], prior.job_id);

    // Unsorted enumeration can encounter either the candidate or temporary first.
    let assert_refusal = |error: &StoreError| {
        assert_eq!(error.kind, ErrorKind::IoUncertain);
        assert!(matches!(
            error.message,
            "unfinished metadata temporary requires offline recovery"
                | "unindexed durable intent requires offline reconciliation"
        ));
    };
    assert_refusal(&store.records().unwrap_err());
    assert_refusal(&store.lookup_request(&submission).unwrap_err());
    assert_refusal(&store.lookup_request(&prior_submission).unwrap_err());
    let frozen = store.write(&candidate).unwrap_err();
    assert_eq!(frozen.kind, ErrorKind::IoUncertain);
    assert_eq!(
        frozen.message,
        "journal is frozen after an earlier persistence failure"
    );
    assert_eq!(
        publisher
            .read_stream(
                &prior.job_id,
                prior.result_digest.as_deref().unwrap(),
                Stream::Stdout,
            )
            .unwrap(),
        b"prior verified bytes"
    );
    drop(publisher);
    drop(store);

    let refused = Store::open_with_directory_sync(&state, |_| {
        panic!("startup sync preceded inconsistent catalog refusal")
    })
    .err()
    .expect("restart accepted uncertain catalog");
    assert_refusal(&refused);
    let refused = Scheduler::open(Config {
        state: state.clone(),
        root: None,
        launcher: state.join("never-launcher"),
        doctor: state.join("never-doctor"),
    })
    .err()
    .expect("scheduler opened inconsistent catalog");
    assert_refusal(
        refused
            .downcast_ref::<StoreError>()
            .expect("Store refusal did not precede doctor or recovery"),
    );
    assert_missing(&state.join("scratch"));
    assert_missing(&state.join("never-launcher"));
    assert_missing(&state.join("never-doctor"));
    let publisher = Publisher::open(&state).unwrap();
    assert_eq!(
        publisher
            .read_stream(
                &prior.job_id,
                prior.result_digest.as_deref().unwrap(),
                Stream::Stdout
            )
            .unwrap(),
        b"prior verified bytes"
    );
    assert_eq!(std::fs::read(&catalog_path).unwrap(), old_catalog);
    assert_eq!(identity(&catalog_path), old_catalog_identity);
    assert_eq!(std::fs::read(&prior_path).unwrap(), prior_bytes);
    assert_eq!(identity(&prior_path), prior_identity);
    assert_eq!(std::fs::read(&candidate_path).unwrap(), candidate_bytes);
    assert_eq!(identity(&candidate_path), candidate_identity);
    assert_eq!(std::fs::read(uncertain_path).unwrap(), uncertain_bytes);
    assert_eq!(identity(uncertain_path), uncertain_identity);
    assert_eq!(std::fs::read_dir(&records).unwrap().count(), 4);
    for (path, before) in bundle_paths.iter().zip(bundle_before) {
        assert_eq!((identity(path), std::fs::read(path).unwrap()), before);
    }
    assert_missing(&state.join("results").join(&candidate.job_id));
    println!("catalog_write_rename point={} modeled_errno=EIO initial_record_directory_sync=real temporary_bytes={} admission_acknowledged=false candidate=QUEUED_INTENT_sequence1_named_unindexed old_catalog=exact_prior_only prior_record_and_bundle=byte_inode_identical candidate_identity=retained temporary_identity=retained prior_result=fresh_publisher_verified mutation=frozen inventory=refused both_retry_lookups=refused restart=refused startup_sync=not_reached scratch_created=false guest_executions_credited=0", point.label(), uncertain_bytes.len());
}

// Fresh empty-catalog front half only: reuse the existing generic write and
// catalog-specific sync seams, armed immediately before the first Store open.
#[derive(Clone, Copy)]
enum FreshCatalogFrontFault {
    TemporaryWrite,
    TemporarySync,
}

impl FreshCatalogFrontFault {
    fn label(self) -> &'static str {
        match self {
            Self::TemporaryWrite => "temporary_write_after_8_byte_prefix",
            Self::TemporarySync => "temporary_file_sync_before_syscall",
        }
    }

    fn diagnostic(self) -> &'static str {
        match self {
            Self::TemporaryWrite => "cannot write metadata temporary",
            Self::TemporarySync => "cannot sync metadata temporary",
        }
    }
}

fn fresh_catalog_front_names(path: &Path) -> Vec<String> {
    let mut names: Vec<_> = std::fs::read_dir(path)
        .unwrap()
        .map(|entry| entry.unwrap().file_name().into_string().unwrap())
        .collect();
    names.sort();
    names
}

fn fresh_catalog_front_assert_missing(path: &Path) {
    assert_eq!(
        path.symlink_metadata().unwrap_err().raw_os_error(),
        Some(libc::ENOENT)
    );
}

fn fresh_catalog_front_owned(path: &Path, directory: bool) -> (u64, u64, u32, u32, u64, u64) {
    use std::os::unix::fs::MetadataExt;

    let info = path.symlink_metadata().unwrap();
    assert_eq!(info.uid(), rustix::process::geteuid().as_raw());
    if directory {
        assert!(info.is_dir());
        assert_eq!(info.mode() & 0o7777, 0o700);
    } else {
        assert!(info.is_file());
        assert_eq!(info.nlink(), 1);
        assert_eq!(info.mode() & 0o7777, 0o600);
    }
    (
        info.dev(),
        info.ino(),
        info.uid(),
        info.mode(),
        info.nlink(),
        info.len(),
    )
}

fn fresh_catalog_front_new_state(label: &str) -> PathBuf {
    let root = PathBuf::from(
        std::env::var_os("HEARTHRUN_ARTIFACT_TEST_ROOT")
            .expect("set HEARTHRUN_ARTIFACT_TEST_ROOT to the dedicated capped tmpfs"),
    );
    assert!(root.is_absolute() && root.canonicalize().unwrap() == root);
    let uid = rustix::process::geteuid().as_raw();
    let mount = open_root(&root, uid).unwrap();
    let space = fs::fstatvfs(&mount).unwrap();
    assert_ne!(uid, 0);
    assert_eq!(fs::fstatfs(&mount).unwrap().f_type as u64, 0x0102_1994);
    assert!((1..=128 * 1024 * 1024).contains(&(space.f_blocks * space.f_frsize)));
    assert!(!FAIL_NEXT_TEMPORARY_SYNC.with(Cell::get));
    assert!(TERMINAL_METADATA_FAILURE.with(|pending| pending.get().is_none()));
    assert!(!FAIL_NEXT_CATALOG_TEMPORARY_SYNC.with(Cell::get));
    assert!(!FAIL_NEXT_INITIAL_RECORD_RENAME.with(Cell::get));
    assert!(INITIAL_RECORD_PERSISTENCE_FAILURE.with(|pending| pending.get().is_none()));
    let state = root.join(format!(
        "fresh-catalog-front-{label}-{}",
        random_id().unwrap()
    ));
    std::fs::DirBuilder::new()
        .mode(0o700)
        .create(&state)
        .unwrap();
    fresh_catalog_front_owned(&state, true);
    assert!(fresh_catalog_front_names(&state).is_empty());
    state
}

fn fresh_catalog_front_empty_document(bytes: &[u8]) -> String {
    // Independent schema/byte oracle: never use Store's catalog encoder.
    let document: serde_json::Value = serde_json::from_slice(bytes).unwrap();
    let object = document.as_object().unwrap();
    assert_eq!(object.len(), 3);
    assert_eq!(object["v"], json!(1));
    assert_eq!(object["entries"], json!([]));
    let instance = object["instance_id"].as_str().unwrap();
    assert!(valid_id(instance));
    assert_eq!(
        bytes,
        format!("{{\"v\":1,\"instance_id\":\"{instance}\",\"entries\":[]}}").as_bytes()
    );
    instance.to_owned()
}

#[test]
fn fresh_catalog_front_temporary_write_eio_preserves_prefix_and_refuses_startup() {
    observe_fresh_catalog_front_error(FreshCatalogFrontFault::TemporaryWrite);
}

#[test]
fn fresh_catalog_front_temporary_sync_eio_preserves_document_and_refuses_startup() {
    observe_fresh_catalog_front_error(FreshCatalogFrontFault::TemporarySync);
}

fn observe_fresh_catalog_front_error(point: FreshCatalogFrontFault) {
    use crate::scheduler::{Config, Scheduler};

    let state = fresh_catalog_front_new_state(point.label());
    let root_before = fresh_catalog_front_owned(&state, true);
    println!("fresh_catalog_front preflight point={} state=empty startup_attempts=0 admission_attempts=0 result_receipts=0 guest_executions_credited=0", point.label());
    let (outcome, pending) = match point {
        FreshCatalogFrontFault::TemporaryWrite => {
            let fault = TerminalMetadataFailure::arm(TerminalMetadataFault::TemporaryWrite);
            let outcome = Store::open(&state);
            let pending = fault.pending();
            drop(fault);
            (outcome, pending)
        }
        FreshCatalogFrontFault::TemporarySync => {
            let fault = CatalogTemporarySyncFailure::arm();
            let outcome = Store::open(&state);
            let pending = fault.pending();
            drop(fault);
            (outcome, pending)
        }
    };
    assert!(
        !pending,
        "actual fresh catalog front-half seam was not reached"
    );
    let error = outcome
        .err()
        .expect("failed fresh catalog operation returned a Store");
    assert_eq!(error.kind, ErrorKind::IoUncertain);
    assert_eq!(error.message, point.diagnostic());
    assert_eq!(
        error.io_error().and_then(io::Error::raw_os_error),
        Some(libc::EIO)
    );

    let records = state.join(RECORDS_NAME);
    let lock = state.join(LOCK_NAME);
    assert_eq!(fresh_catalog_front_names(&state), [RECORDS_NAME, LOCK_NAME]);
    let names = fresh_catalog_front_names(&records);
    assert_eq!(names.len(), 1);
    let temporary_name = &names[0];
    let temporary_id = temporary_name
        .strip_prefix(".tmp-")
        .and_then(|name| name.strip_suffix(".json"))
        .expect("unexpected initial records entry");
    assert!(valid_id(temporary_id));
    let temporary = records.join(temporary_name);
    let paths = [&state, &lock, &records, &temporary];
    let identities =
        paths.map(|path| fresh_catalog_front_owned(path, path == &state || path == &records));
    assert_eq!(
        (identities[0].0, identities[0].1),
        (root_before.0, root_before.1)
    );
    let lock_bytes = std::fs::read(&lock).unwrap();
    assert!(lock_bytes.is_empty());
    let uncertain_bytes = std::fs::read(&temporary).unwrap();
    assert_eq!(identities[3].5, uncertain_bytes.len() as u64);
    match point {
        FreshCatalogFrontFault::TemporaryWrite => {
            assert_eq!(WRITE_PREFIX_BYTES, 8);
            assert_eq!(uncertain_bytes.as_slice(), b"{\"v\":1,\"");
            assert_eq!(uncertain_bytes.len(), 8);
            assert!(serde_json::from_slice::<serde_json::Value>(&uncertain_bytes).is_err());
        }
        FreshCatalogFrontFault::TemporarySync => {
            fresh_catalog_front_empty_document(&uncertain_bytes);
        }
    }
    let assert_preserved = || {
        assert_eq!(fresh_catalog_front_names(&state), [RECORDS_NAME, LOCK_NAME]);
        assert_eq!(fresh_catalog_front_names(&records), names);
        for (path, identity) in paths.into_iter().zip(identities) {
            assert_eq!(
                fresh_catalog_front_owned(path, path == &state || path == &records),
                identity
            );
        }
        assert_eq!(std::fs::read(&lock).unwrap(), lock_bytes);
        assert_eq!(std::fs::read(&temporary).unwrap(), uncertain_bytes);
        for absent in [
            state.join(INSTANCE_NAME),
            records.join(CATALOG_NAME),
            state.join("results"),
            state.join("scratch"),
            state.join("never-launcher"),
            state.join("never-doctor"),
        ] {
            fresh_catalog_front_assert_missing(&absent);
        }
    };
    assert_preserved();

    // Missing instance + present records refuses before inventory and the final
    // startup resync callback. Do not assert initialized-state temp diagnostics.
    let mut resync_calls = 0;
    let refused = Store::open_with_directory_sync(&state, |_| {
        resync_calls += 1;
        panic!("final startup resync preceded missing-instance refusal")
    })
    .err()
    .expect("fresh partial initialization was accepted on reopen");
    assert_eq!(resync_calls, 0);
    assert_eq!(refused.kind, ErrorKind::MissingData);
    assert_eq!(
        refused.message,
        "instance or records directory is missing; refusing reinitialization"
    );
    assert!(refused.io_error().is_none());
    assert_preserved();
    let refused = Scheduler::open(Config {
        state: state.clone(),
        root: None,
        launcher: state.join("never-launcher"),
        doctor: state.join("never-doctor"),
    })
    .err()
    .expect("Scheduler accepted fresh partial initialization");
    let refused = refused
        .downcast_ref::<StoreError>()
        .expect("Store refusal did not precede scratch/doctor/recovery");
    assert_eq!(refused.kind, ErrorKind::MissingData);
    assert_eq!(
        refused.message,
        "instance or records directory is missing; refusing reinitialization"
    );
    assert!(refused.io_error().is_none());
    assert_preserved();
    println!("fresh_catalog_front fault={} modeled_errno=EIO temporary_bytes={} initial_store_returned=false admission_attempts=0 result_receipts=0 catalog_name=absent instance_name=absent lock_records_temp=owned_byte_inode_preserved startup_refusal=MissingData final_startup_resync_calls=0 scheduler_refusal=StoreError_MissingData scratch=absent results=absent doctor=not_reached guest_executions_credited=0", point.label(), uncertain_bytes.len());
}

#[test]
fn fresh_catalog_front_success_control_opens_empty_store_and_resyncs_on_reopen() {
    let state = fresh_catalog_front_new_state("success-control");
    let store = Store::open(&state).unwrap();
    assert!(!store.is_frozen());
    assert!(store.records().unwrap().is_empty());
    let submission = Submission {
        request_id: "1".repeat(32),
        profile_id: "example".into(),
        stage_id: "3".repeat(32),
        argv: vec!["empty".into()],
        wall_ms: 1000,
    };
    assert_eq!(store.lookup_request(&submission).unwrap(), None);
    let records = state.join(RECORDS_NAME);
    let lock = state.join(LOCK_NAME);
    let instance = state.join(INSTANCE_NAME);
    let catalog = records.join(CATALOG_NAME);
    assert_eq!(
        fresh_catalog_front_names(&state),
        [INSTANCE_NAME, RECORDS_NAME, LOCK_NAME]
    );
    assert_eq!(fresh_catalog_front_names(&records), [CATALOG_NAME]);
    let paths = [&state, &lock, &records, &instance, &catalog];
    let identities =
        paths.map(|path| fresh_catalog_front_owned(path, path == &state || path == &records));
    let lock_bytes = std::fs::read(&lock).unwrap();
    let catalog_bytes = std::fs::read(&catalog).unwrap();
    let instance_bytes = std::fs::read(&instance).unwrap();
    assert!(lock_bytes.is_empty());
    let instance_id = fresh_catalog_front_empty_document(&catalog_bytes);
    assert_eq!(instance_id, store.instance_id());
    assert_eq!(
        instance_bytes,
        format!("{{\"v\":1,\"instance_id\":\"{instance_id}\"}}").as_bytes()
    );
    drop(store);
    let mut resync_calls = 0;
    let store = Store::open_with_directory_sync(&state, |fd| {
        let observed = fs::fstat(fd).unwrap();
        let expected = [identities[2], identities[0]][resync_calls];
        assert_eq!((observed.st_dev, observed.st_ino), (expected.0, expected.1));
        resync_calls += 1;
        fs::fsync(fd)
    })
    .unwrap();
    assert_eq!(resync_calls, 2);
    assert_eq!(store.instance_id(), instance_id);
    assert!(!store.is_frozen());
    assert!(store.records().unwrap().is_empty());
    assert_eq!(store.lookup_request(&submission).unwrap(), None);
    assert_eq!(
        fresh_catalog_front_names(&state),
        [INSTANCE_NAME, RECORDS_NAME, LOCK_NAME]
    );
    assert_eq!(fresh_catalog_front_names(&records), [CATALOG_NAME]);
    for (path, identity) in paths.into_iter().zip(identities) {
        assert_eq!(
            fresh_catalog_front_owned(path, path == &state || path == &records),
            identity
        );
    }
    assert_eq!(std::fs::read(&lock).unwrap(), lock_bytes);
    assert_eq!(std::fs::read(&catalog).unwrap(), catalog_bytes);
    assert_eq!(std::fs::read(&instance).unwrap(), instance_bytes);
    for absent in ["results", "scratch", "never-launcher", "never-doctor"] {
        fresh_catalog_front_assert_missing(&state.join(absent));
    }
    println!("fresh_catalog_front success_control fresh_store_returned=true reopen_store_returned=true catalog=exact_empty_document instance=exact_same_id records=empty retry=absent final_startup_resync_calls=2 metadata_temporary=absent admission_attempts=0 result_receipts=0 guest_executions_credited=0");
}

// Fresh empty-catalog commit half only. The Store call sites require the first
// catalog (previous == None); instance and lock persistence are out of scope.
#[derive(Clone, Copy, Eq, PartialEq)]
enum FreshCatalogCommitFault {
    NoReplaceRename,
    RecordsDirectorySync,
}

impl FreshCatalogCommitFault {
    fn label(self) -> &'static str {
        match self {
            Self::NoReplaceRename => "noreplace_rename_before_syscall",
            Self::RecordsDirectorySync => "records_directory_sync_before_syscall",
        }
    }

    fn diagnostic(self) -> &'static str {
        match self {
            Self::NoReplaceRename => "cannot publish new metadata without replacement",
            Self::RecordsDirectorySync => "cannot sync published metadata directory",
        }
    }
}

thread_local! {
    static FRESH_CATALOG_COMMIT_FAILURE: Cell<Option<FreshCatalogCommitFault>> = const { Cell::new(None) };
}

fn before_fresh_catalog_commit(point: FreshCatalogCommitFault, bytes: &[u8]) -> io::Result<()> {
    let armed = FRESH_CATALOG_COMMIT_FAILURE.with(|pending| pending.get() == Some(point));
    if armed {
        // Refuse to consume this fault for any nonempty/different catalog.
        // This oracle is independent of Catalog's production encoder.
        assert_eq!(bytes.len(), 69);
        fresh_catalog_front_empty_document(bytes);
        FRESH_CATALOG_COMMIT_FAILURE.with(|pending| pending.set(None));
        Err(io::Error::from_raw_os_error(libc::EIO))
    } else {
        Ok(())
    }
}

pub(super) fn before_fresh_catalog_noreplace_rename(bytes: &[u8]) -> io::Result<()> {
    before_fresh_catalog_commit(FreshCatalogCommitFault::NoReplaceRename, bytes)
}

pub(super) fn before_fresh_catalog_records_directory_sync(bytes: &[u8]) -> io::Result<()> {
    before_fresh_catalog_commit(FreshCatalogCommitFault::RecordsDirectorySync, bytes)
}

struct FreshCatalogCommitFailure;

impl FreshCatalogCommitFailure {
    fn arm(point: FreshCatalogCommitFault) -> Self {
        assert!(!FAIL_NEXT_TEMPORARY_SYNC.with(Cell::get));
        assert!(TERMINAL_METADATA_FAILURE.with(|pending| pending.get().is_none()));
        assert!(!FAIL_NEXT_CATALOG_TEMPORARY_SYNC.with(Cell::get));
        assert!(!FAIL_NEXT_INITIAL_RECORD_RENAME.with(Cell::get));
        assert!(INITIAL_RECORD_PERSISTENCE_FAILURE.with(|pending| pending.get().is_none()));
        assert!(CATALOG_WRITE_RENAME_FAILURE.with(|pending| pending.get().is_none()));
        assert!(FRESH_CATALOG_COMMIT_FAILURE
            .with(|pending| pending.replace(Some(point)))
            .is_none());
        Self
    }

    fn pending(&self) -> bool {
        FRESH_CATALOG_COMMIT_FAILURE.with(|pending| pending.get().is_some())
    }
}

impl Drop for FreshCatalogCommitFailure {
    fn drop(&mut self) {
        FRESH_CATALOG_COMMIT_FAILURE.with(|pending| pending.set(None));
    }
}

#[test]
fn fresh_catalog_commit_noreplace_rename_eio_preserves_synced_temporary_and_refuses_startup() {
    observe_fresh_catalog_commit_error(FreshCatalogCommitFault::NoReplaceRename);
}

#[test]
fn fresh_catalog_commit_records_sync_eio_preserves_named_catalog_and_refuses_startup() {
    observe_fresh_catalog_commit_error(FreshCatalogCommitFault::RecordsDirectorySync);
}

fn observe_fresh_catalog_commit_error(point: FreshCatalogCommitFault) {
    use crate::scheduler::{Config, Scheduler};

    let state = fresh_catalog_front_new_state(point.label());
    let root_before = fresh_catalog_front_owned(&state, true);
    println!("fresh_catalog_commit preflight point={} state=empty startup_attempts=0 admission_attempts=0 result_receipts=0 guest_executions_credited=0", point.label());
    let fault = FreshCatalogCommitFailure::arm(point);
    let outcome = Store::open(&state);
    let pending = fault.pending();
    drop(fault);
    assert!(!pending, "actual fresh catalog commit seam was not reached");
    let error = outcome
        .err()
        .expect("failed fresh catalog commit operation returned a Store");
    assert_eq!(error.kind, ErrorKind::IoUncertain);
    assert_eq!(error.message, point.diagnostic());
    assert_eq!(
        error.io_error().and_then(io::Error::raw_os_error),
        Some(libc::EIO)
    );

    let records = state.join(RECORDS_NAME);
    let lock = state.join(LOCK_NAME);
    let catalog = records.join(CATALOG_NAME);
    assert_eq!(fresh_catalog_front_names(&state), [RECORDS_NAME, LOCK_NAME]);
    let names = fresh_catalog_front_names(&records);
    assert_eq!(names.len(), 1);
    let retained = match point {
        FreshCatalogCommitFault::NoReplaceRename => {
            let temporary_id = names[0]
                .strip_prefix(".tmp-")
                .and_then(|name| name.strip_suffix(".json"))
                .expect("rename failure did not retain the catalog temporary");
            assert!(valid_id(temporary_id));
            fresh_catalog_front_assert_missing(&catalog);
            records.join(&names[0])
        }
        FreshCatalogCommitFault::RecordsDirectorySync => {
            assert_eq!(names, [CATALOG_NAME]);
            catalog.clone()
        }
    };
    let paths = [&state, &lock, &records, &retained];
    let identities =
        paths.map(|path| fresh_catalog_front_owned(path, path == &state || path == &records));
    assert_eq!(
        (identities[0].0, identities[0].1),
        (root_before.0, root_before.1)
    );
    let lock_bytes = std::fs::read(&lock).unwrap();
    assert!(lock_bytes.is_empty());
    let retained_bytes = std::fs::read(&retained).unwrap();
    assert_eq!(retained_bytes.len(), 69);
    assert_eq!(identities[3].5, 69);
    fresh_catalog_front_empty_document(&retained_bytes);
    let assert_preserved = || {
        assert_eq!(fresh_catalog_front_names(&state), [RECORDS_NAME, LOCK_NAME]);
        assert_eq!(fresh_catalog_front_names(&records), names);
        for (path, identity) in paths.into_iter().zip(identities) {
            assert_eq!(
                fresh_catalog_front_owned(path, path == &state || path == &records),
                identity
            );
        }
        assert_eq!(std::fs::read(&lock).unwrap(), lock_bytes);
        assert_eq!(std::fs::read(&retained).unwrap(), retained_bytes);
        if point == FreshCatalogCommitFault::NoReplaceRename {
            fresh_catalog_front_assert_missing(&catalog);
        }
        for absent in [
            state.join(INSTANCE_NAME),
            state.join("results"),
            state.join("scratch"),
            state.join("never-launcher"),
            state.join("never-doctor"),
        ] {
            fresh_catalog_front_assert_missing(&absent);
        }
    };
    assert_preserved();

    // A valid named catalog alone is still incomplete initialization. Both
    // cases must stop before inventory or the final startup resync callback.
    let mut resync_calls = 0;
    let refused = Store::open_with_directory_sync(&state, |_| {
        resync_calls += 1;
        panic!("final startup resync preceded missing-instance refusal")
    })
    .err()
    .expect("fresh partial catalog commit was accepted on reopen");
    assert_eq!(resync_calls, 0);
    assert_eq!(refused.kind, ErrorKind::MissingData);
    assert_eq!(
        refused.message,
        "instance or records directory is missing; refusing reinitialization"
    );
    assert!(refused.io_error().is_none());
    assert_preserved();
    let refused = Scheduler::open(Config {
        state: state.clone(),
        root: None,
        launcher: state.join("never-launcher"),
        doctor: state.join("never-doctor"),
    })
    .err()
    .expect("Scheduler accepted fresh partial catalog commit");
    let refused = refused
        .downcast_ref::<StoreError>()
        .expect("Store refusal did not precede scratch/doctor/recovery");
    assert_eq!(refused.kind, ErrorKind::MissingData);
    assert_eq!(
        refused.message,
        "instance or records directory is missing; refusing reinitialization"
    );
    assert!(refused.io_error().is_none());
    assert_preserved();
    let (catalog_name, temporary_name, rename) = match point {
        FreshCatalogCommitFault::NoReplaceRename => {
            ("absent", "owned_exact_empty_document", "not_reached")
        }
        FreshCatalogCommitFault::RecordsDirectorySync => (
            "owned_exact_empty_document",
            "absent",
            "real_noreplace_completed",
        ),
    };
    println!("fresh_catalog_commit fault={} modeled_errno=EIO temporary_file_sync=real catalog_rename={} retained_bytes=69 catalog_name={} temporary_name={} initial_store_returned=false admission_attempts=0 result_receipts=0 instance_name=absent lock_records_retained=owned_byte_inode_preserved startup_refusal=MissingData final_startup_resync_calls=0 scheduler_refusal=StoreError_MissingData scratch=absent results=absent doctor=not_reached guest_executions_credited=0", point.label(), rename, catalog_name, temporary_name);
}

// Fresh instance front half only. The Store seams require INSTANCE_NAME with
// no previous identity; catalog publication has already completed normally.
#[derive(Clone, Copy, Eq, PartialEq)]
enum FreshInstanceFrontFault {
    TemporaryWrite,
    TemporarySync,
}

impl FreshInstanceFrontFault {
    fn label(self) -> &'static str {
        match self {
            Self::TemporaryWrite => "temporary_write_after_8_byte_prefix",
            Self::TemporarySync => "temporary_file_sync_before_syscall",
        }
    }

    fn diagnostic(self) -> &'static str {
        match self {
            Self::TemporaryWrite => "cannot write metadata temporary",
            Self::TemporarySync => "cannot sync metadata temporary",
        }
    }
}

type FreshInstanceFrontIdentity = (u64, u64, u32, u32, u64, u64);

struct FreshInstanceFrontObservation {
    root: FreshInstanceFrontIdentity,
    records: FreshInstanceFrontIdentity,
    catalog: FreshInstanceFrontIdentity,
    temporary: FreshInstanceFrontIdentity,
    catalog_bytes: Vec<u8>,
}

thread_local! {
    static FRESH_INSTANCE_FRONT_FAILURE: Cell<Option<FreshInstanceFrontFault>> = const { Cell::new(None) };
    static FRESH_INSTANCE_FRONT_OBSERVATION: std::cell::RefCell<Option<FreshInstanceFrontObservation>> = const { std::cell::RefCell::new(None) };
}

fn fresh_instance_front_descriptor(
    fd: &impl rustix::fd::AsFd,
    directory: bool,
) -> FreshInstanceFrontIdentity {
    let info = fs::fstat(fd).unwrap();
    assert_eq!(info.st_uid, rustix::process::geteuid().as_raw());
    if directory {
        assert_eq!(FileType::from_raw_mode(info.st_mode), FileType::Directory);
        assert_eq!(info.st_mode & 0o7777, 0o700);
    } else {
        assert_eq!(FileType::from_raw_mode(info.st_mode), FileType::RegularFile);
        assert_eq!(info.st_nlink, 1);
        assert_eq!(info.st_mode & 0o7777, 0o600);
    }
    assert!(info.st_size >= 0);
    (
        info.st_dev,
        info.st_ino,
        info.st_uid,
        info.st_mode,
        info.st_nlink,
        info.st_size as u64,
    )
}

fn observe_fresh_instance_front_seam(directory: &OwnedFd, file: &File, bytes: &[u8]) {
    let uid = rustix::process::geteuid().as_raw();
    let records = open_directory(directory, RECORDS_NAME, uid).unwrap();
    let (catalog_bytes, catalog_stat) =
        read_owned_file(&records, CATALOG_NAME, MAX_CATALOG_BYTES, uid).unwrap();
    let instance = fresh_catalog_front_empty_document(&catalog_bytes);
    assert_eq!(catalog_bytes.len(), 69);
    assert_eq!(instance.len(), 32);
    assert!(instance
        .bytes()
        .all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f')));
    // Independent exact instance byte oracle; never use Instance's encoder.
    assert_eq!(
        bytes,
        format!("{{\"v\":1,\"instance_id\":\"{instance}\"}}").as_bytes()
    );
    assert_eq!(bytes.len(), 56);
    assert!(!exists(directory, INSTANCE_NAME).unwrap());
    let observed = FreshInstanceFrontObservation {
        root: fresh_instance_front_descriptor(directory, true),
        records: fresh_instance_front_descriptor(&records, true),
        catalog: (
            catalog_stat.st_dev,
            catalog_stat.st_ino,
            catalog_stat.st_uid,
            catalog_stat.st_mode,
            catalog_stat.st_nlink,
            catalog_stat.st_size as u64,
        ),
        temporary: fresh_instance_front_descriptor(file, false),
        catalog_bytes,
    };
    FRESH_INSTANCE_FRONT_OBSERVATION.with(|seen| {
        assert!(seen.borrow_mut().replace(observed).is_none());
    });
}

pub(super) fn before_fresh_instance_temporary_write(
    directory: &OwnedFd,
    file: &mut File,
    bytes: &[u8],
) -> io::Result<()> {
    if FRESH_INSTANCE_FRONT_FAILURE
        .with(|pending| pending.get() == Some(FreshInstanceFrontFault::TemporaryWrite))
    {
        // Eight actual bytes, then modeled EIO. No complete write, file sync,
        // instance rename or root directory sync follows this error.
        assert!(bytes.len() > 8);
        file.write_all(&bytes[..8])?;
        observe_fresh_instance_front_seam(directory, file, bytes);
        FRESH_INSTANCE_FRONT_FAILURE.with(|pending| pending.set(None));
        Err(io::Error::from_raw_os_error(libc::EIO))
    } else {
        Ok(())
    }
}

pub(super) fn before_fresh_instance_temporary_sync(
    directory: &OwnedFd,
    file: &File,
    bytes: &[u8],
) -> io::Result<()> {
    if FRESH_INSTANCE_FRONT_FAILURE
        .with(|pending| pending.get() == Some(FreshInstanceFrontFault::TemporarySync))
    {
        // The real complete write has finished; model EIO before file fsync.
        observe_fresh_instance_front_seam(directory, file, bytes);
        FRESH_INSTANCE_FRONT_FAILURE.with(|pending| pending.set(None));
        Err(io::Error::from_raw_os_error(libc::EIO))
    } else {
        Ok(())
    }
}

struct FreshInstanceFrontFailure;

impl FreshInstanceFrontFailure {
    fn arm(point: FreshInstanceFrontFault) -> Self {
        assert!(!FAIL_NEXT_TEMPORARY_SYNC.with(Cell::get));
        assert!(TERMINAL_METADATA_FAILURE.with(|pending| pending.get().is_none()));
        assert!(!FAIL_NEXT_CATALOG_TEMPORARY_SYNC.with(Cell::get));
        assert!(!FAIL_NEXT_INITIAL_RECORD_RENAME.with(Cell::get));
        assert!(INITIAL_RECORD_PERSISTENCE_FAILURE.with(|pending| pending.get().is_none()));
        assert!(CATALOG_WRITE_RENAME_FAILURE.with(|pending| pending.get().is_none()));
        assert!(FRESH_CATALOG_COMMIT_FAILURE.with(|pending| pending.get().is_none()));
        assert!(FRESH_INSTANCE_FRONT_OBSERVATION.with(|seen| seen.borrow().is_none()));
        assert!(FRESH_INSTANCE_FRONT_FAILURE
            .with(|pending| pending.replace(Some(point)))
            .is_none());
        Self
    }

    fn pending(&self) -> bool {
        FRESH_INSTANCE_FRONT_FAILURE.with(|pending| pending.get().is_some())
    }
}

impl Drop for FreshInstanceFrontFailure {
    fn drop(&mut self) {
        FRESH_INSTANCE_FRONT_FAILURE.with(|pending| pending.set(None));
    }
}

fn fresh_instance_front_new_state(label: &str) -> PathBuf {
    let root = PathBuf::from(
        std::env::var_os("HEARTHRUN_ARTIFACT_TEST_ROOT")
            .expect("set HEARTHRUN_ARTIFACT_TEST_ROOT to the dedicated capped tmpfs"),
    );
    assert!(root.is_absolute() && root.canonicalize().unwrap() == root);
    let uid = rustix::process::geteuid().as_raw();
    let mount = open_root(&root, uid).unwrap();
    let space = fs::fstatvfs(&mount).unwrap();
    assert_ne!(uid, 0);
    assert_eq!(fs::fstatfs(&mount).unwrap().f_type as u64, 0x0102_1994);
    assert!((1..=128 * 1024 * 1024).contains(&(space.f_blocks * space.f_frsize)));
    assert!(!FAIL_NEXT_TEMPORARY_SYNC.with(Cell::get));
    assert!(TERMINAL_METADATA_FAILURE.with(|pending| pending.get().is_none()));
    assert!(!FAIL_NEXT_CATALOG_TEMPORARY_SYNC.with(Cell::get));
    assert!(!FAIL_NEXT_INITIAL_RECORD_RENAME.with(Cell::get));
    assert!(INITIAL_RECORD_PERSISTENCE_FAILURE.with(|pending| pending.get().is_none()));
    assert!(CATALOG_WRITE_RENAME_FAILURE.with(|pending| pending.get().is_none()));
    assert!(FRESH_CATALOG_COMMIT_FAILURE.with(|pending| pending.get().is_none()));
    assert!(FRESH_INSTANCE_FRONT_FAILURE.with(|pending| pending.get().is_none()));
    assert!(FRESH_INSTANCE_FRONT_OBSERVATION.with(|seen| seen.borrow().is_none()));
    let state = root.join(format!(
        "fresh-instance-front-{label}-{}",
        random_id().unwrap()
    ));
    std::fs::DirBuilder::new()
        .mode(0o700)
        .create(&state)
        .unwrap();
    fresh_catalog_front_owned(&state, true);
    assert!(fresh_catalog_front_names(&state).is_empty());
    state
}

#[test]
fn fresh_instance_front_temporary_write_eio_preserves_prefix_and_refuses_startup() {
    observe_fresh_instance_front_error(FreshInstanceFrontFault::TemporaryWrite);
}

#[test]
fn fresh_instance_front_temporary_sync_eio_preserves_document_and_refuses_startup() {
    observe_fresh_instance_front_error(FreshInstanceFrontFault::TemporarySync);
}

fn observe_fresh_instance_front_error(point: FreshInstanceFrontFault) {
    use crate::scheduler::{Config, Scheduler};

    let state = fresh_instance_front_new_state(point.label());
    let root_before = fresh_catalog_front_owned(&state, true);
    println!("fresh_instance_front preflight point={} state=empty startup_attempts=0 admission_attempts=0 result_receipts=0 guest_executions_credited=0", point.label());
    let fault = FreshInstanceFrontFailure::arm(point);
    let outcome = Store::open(&state);
    let pending = fault.pending();
    drop(fault);
    assert!(
        !pending,
        "actual fresh instance front-half seam was not reached"
    );
    let observed = FRESH_INSTANCE_FRONT_OBSERVATION
        .with(|seen| seen.borrow_mut().take())
        .expect("fresh instance seam did not record owned descriptors");
    let error = outcome
        .err()
        .expect("failed fresh instance front operation returned a Store");
    assert_eq!(error.kind, ErrorKind::IoUncertain);
    assert_eq!(error.message, point.diagnostic());
    assert_eq!(
        error.io_error().and_then(io::Error::raw_os_error),
        Some(libc::EIO)
    );

    let records = state.join(RECORDS_NAME);
    let lock = state.join(LOCK_NAME);
    let catalog = records.join(CATALOG_NAME);
    let names = fresh_catalog_front_names(&state);
    assert_eq!(names.len(), 3);
    assert_eq!(&names[1..], [RECORDS_NAME, LOCK_NAME]);
    let temporary_id = names[0]
        .strip_prefix(".tmp-")
        .and_then(|name| name.strip_suffix(".json"))
        .expect("instance error did not retain a root temporary");
    assert_eq!(temporary_id.len(), 32);
    assert!(temporary_id
        .bytes()
        .all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f')));
    let temporary = state.join(&names[0]);
    assert_eq!(fresh_catalog_front_names(&records), [CATALOG_NAME]);
    let paths = [&state, &lock, &records, &catalog, &temporary];
    let identities =
        paths.map(|path| fresh_catalog_front_owned(path, path == &state || path == &records));
    assert_eq!(identities[0], observed.root);
    assert_eq!(identities[2], observed.records);
    assert_eq!(identities[3], observed.catalog);
    assert_eq!(identities[4], observed.temporary);
    assert_eq!(
        (identities[0].0, identities[0].1),
        (root_before.0, root_before.1)
    );
    let lock_bytes = std::fs::read(&lock).unwrap();
    assert!(lock_bytes.is_empty());
    let catalog_bytes = std::fs::read(&catalog).unwrap();
    assert_eq!(catalog_bytes, observed.catalog_bytes);
    let instance_id = fresh_catalog_front_empty_document(&catalog_bytes);
    let uncertain_bytes = std::fs::read(&temporary).unwrap();
    match point {
        FreshInstanceFrontFault::TemporaryWrite => {
            assert_eq!(uncertain_bytes.as_slice(), b"{\"v\":1,\"");
            assert_eq!(uncertain_bytes.len(), 8);
            assert!(serde_json::from_slice::<serde_json::Value>(&uncertain_bytes).is_err());
        }
        FreshInstanceFrontFault::TemporarySync => {
            assert_eq!(uncertain_bytes.len(), 56);
            assert_eq!(
                uncertain_bytes,
                format!("{{\"v\":1,\"instance_id\":\"{instance_id}\"}}").as_bytes()
            );
        }
    }
    let assert_preserved = || {
        assert_eq!(fresh_catalog_front_names(&state), names);
        assert_eq!(fresh_catalog_front_names(&records), [CATALOG_NAME]);
        for (path, identity) in paths.into_iter().zip(identities) {
            assert_eq!(
                fresh_catalog_front_owned(path, path == &state || path == &records),
                identity
            );
        }
        assert_eq!(std::fs::read(&lock).unwrap(), lock_bytes);
        assert_eq!(std::fs::read(&catalog).unwrap(), catalog_bytes);
        assert_eq!(std::fs::read(&temporary).unwrap(), uncertain_bytes);
        for absent in [
            "instance.json",
            "results",
            "scratch",
            "never-launcher",
            "never-doctor",
        ] {
            fresh_catalog_front_assert_missing(&state.join(absent));
        }
    };
    assert_preserved();

    // Missing instance + present records refuses before inventory and the final
    // ordered records/root startup resync, even with a valid named catalog.
    let mut resync_calls = 0;
    let refused = Store::open_with_directory_sync(&state, |_| {
        resync_calls += 1;
        panic!("final startup resync preceded missing-instance refusal")
    })
    .err()
    .expect("fresh partial instance initialization was accepted on reopen");
    assert_eq!(resync_calls, 0);
    assert_eq!(refused.kind, ErrorKind::MissingData);
    assert_eq!(
        refused.message,
        "instance or records directory is missing; refusing reinitialization"
    );
    assert!(refused.io_error().is_none());
    assert_preserved();
    let refused = Scheduler::open(Config {
        state: state.clone(),
        root: None,
        launcher: state.join("never-launcher"),
        doctor: state.join("never-doctor"),
    })
    .err()
    .expect("Scheduler accepted fresh partial instance initialization");
    let refused = refused
        .downcast_ref::<StoreError>()
        .expect("Store refusal did not precede scratch/doctor/recovery");
    assert_eq!(refused.kind, ErrorKind::MissingData);
    assert_eq!(
        refused.message,
        "instance or records directory is missing; refusing reinitialization"
    );
    assert!(refused.io_error().is_none());
    assert_preserved();
    println!("fresh_instance_front fault={} modeled_errno=EIO catalog_write_sync_noreplace_records_sync=real catalog=exact_69_byte_empty_document temporary_bytes={} initial_store_returned=false admission_attempts=0 result_receipts=0 instance_name=absent lock_records_catalog_temp=owned_byte_inode_preserved startup_refusal=MissingData final_startup_resync_calls=0 scheduler_refusal=StoreError_MissingData scratch=absent results=absent doctor=not_reached guest_executions_credited=0", point.label(), uncertain_bytes.len());
}

#[test]
fn fresh_instance_front_success_control_opens_empty_store_and_resyncs_on_reopen() {
    let state = fresh_instance_front_new_state("success-control");
    let store = Store::open(&state).unwrap();
    assert!(!store.is_frozen());
    assert!(store.records().unwrap().is_empty());
    let submission = Submission {
        request_id: "1".repeat(32),
        profile_id: "example".into(),
        stage_id: "3".repeat(32),
        argv: vec!["empty".into()],
        wall_ms: 1000,
    };
    assert_eq!(store.lookup_request(&submission).unwrap(), None);
    let records = state.join(RECORDS_NAME);
    let lock = state.join(LOCK_NAME);
    let instance = state.join(INSTANCE_NAME);
    let catalog = records.join(CATALOG_NAME);
    assert_eq!(
        fresh_catalog_front_names(&state),
        [INSTANCE_NAME, RECORDS_NAME, LOCK_NAME]
    );
    assert_eq!(fresh_catalog_front_names(&records), [CATALOG_NAME]);
    let paths = [&state, &lock, &records, &instance, &catalog];
    let identities =
        paths.map(|path| fresh_catalog_front_owned(path, path == &state || path == &records));
    let lock_bytes = std::fs::read(&lock).unwrap();
    let catalog_bytes = std::fs::read(&catalog).unwrap();
    let instance_bytes = std::fs::read(&instance).unwrap();
    assert!(lock_bytes.is_empty());
    let instance_id = fresh_catalog_front_empty_document(&catalog_bytes);
    assert_eq!(instance_id, store.instance_id());
    assert_eq!(
        instance_bytes,
        format!("{{\"v\":1,\"instance_id\":\"{instance_id}\"}}").as_bytes()
    );
    drop(store);
    let mut resync_calls = 0;
    let store = Store::open_with_directory_sync(&state, |fd| {
        let observed = fs::fstat(fd).unwrap();
        let expected = [identities[2], identities[0]][resync_calls];
        assert_eq!((observed.st_dev, observed.st_ino), (expected.0, expected.1));
        resync_calls += 1;
        fs::fsync(fd)
    })
    .unwrap();
    assert_eq!(resync_calls, 2);
    assert_eq!(store.instance_id(), instance_id);
    assert!(!store.is_frozen());
    assert!(store.records().unwrap().is_empty());
    assert_eq!(store.lookup_request(&submission).unwrap(), None);
    assert_eq!(
        fresh_catalog_front_names(&state),
        [INSTANCE_NAME, RECORDS_NAME, LOCK_NAME]
    );
    assert_eq!(fresh_catalog_front_names(&records), [CATALOG_NAME]);
    for (path, identity) in paths.into_iter().zip(identities) {
        assert_eq!(
            fresh_catalog_front_owned(path, path == &state || path == &records),
            identity
        );
    }
    assert_eq!(std::fs::read(&lock).unwrap(), lock_bytes);
    assert_eq!(std::fs::read(&catalog).unwrap(), catalog_bytes);
    assert_eq!(std::fs::read(&instance).unwrap(), instance_bytes);
    for absent in ["results", "scratch", "never-launcher", "never-doctor"] {
        fresh_catalog_front_assert_missing(&state.join(absent));
    }
    println!("fresh_instance_front success_control fresh_store_returned=true reopen_store_returned=true catalog=exact_empty_document instance=exact_same_id records=empty retry=absent final_startup_resync_calls=2 metadata_temporary=absent admission_attempts=0 result_receipts=0 guest_executions_credited=0");
}

// Fresh instance commit half only: real file write/fsync and validation have
// completed. The first empty catalog was published and synced normally.
#[derive(Clone, Copy, Eq, PartialEq)]
enum FreshInstanceCommitFault {
    NoReplaceRename,
    RootDirectorySync,
}

impl FreshInstanceCommitFault {
    fn label(self) -> &'static str {
        match self {
            Self::NoReplaceRename => "noreplace_rename_before_syscall",
            Self::RootDirectorySync => "root_directory_sync_before_syscall",
        }
    }

    fn diagnostic(self) -> &'static str {
        match self {
            Self::NoReplaceRename => "cannot publish new metadata without replacement",
            Self::RootDirectorySync => "cannot sync published metadata directory",
        }
    }
}

struct FreshInstanceCommitObservation {
    root: FreshInstanceFrontIdentity,
    records: FreshInstanceFrontIdentity,
    catalog: FreshInstanceFrontIdentity,
    instance: FreshInstanceFrontIdentity,
    catalog_bytes: Vec<u8>,
}

thread_local! {
    static FRESH_INSTANCE_COMMIT_FAILURE: Cell<Option<FreshInstanceCommitFault>> = const { Cell::new(None) };
    static FRESH_INSTANCE_COMMIT_OBSERVATION: std::cell::RefCell<Option<FreshInstanceCommitObservation>> = const { std::cell::RefCell::new(None) };
}

fn before_fresh_instance_commit(
    point: FreshInstanceCommitFault,
    directory: &OwnedFd,
    file: &File,
    bytes: &[u8],
) -> io::Result<()> {
    if !FRESH_INSTANCE_COMMIT_FAILURE.with(|pending| pending.get() == Some(point)) {
        return Ok(());
    }
    let uid = rustix::process::geteuid().as_raw();
    let records = open_directory(directory, RECORDS_NAME, uid).unwrap();
    let (catalog_bytes, catalog_stat) =
        read_owned_file(&records, CATALOG_NAME, MAX_CATALOG_BYTES, uid).unwrap();
    let instance_id = fresh_catalog_front_empty_document(&catalog_bytes);
    assert_eq!(catalog_bytes.len(), 69);
    assert_eq!(instance_id.len(), 32);
    assert!(instance_id
        .bytes()
        .all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f')));
    // Independent exact-byte oracle; never call the production Instance encoder.
    assert_eq!(
        bytes,
        format!("{{\"v\":1,\"instance_id\":\"{instance_id}\"}}").as_bytes()
    );
    assert_eq!(bytes.len(), 56);
    let instance = fresh_instance_front_descriptor(file, false);
    assert_eq!(instance.5, 56);
    match point {
        FreshInstanceCommitFault::NoReplaceRename => {
            assert!(!exists(directory, INSTANCE_NAME).unwrap());
        }
        FreshInstanceCommitFault::RootDirectorySync => {
            let (named_bytes, named) =
                read_owned_file(directory, INSTANCE_NAME, MAX_INSTANCE_BYTES, uid).unwrap();
            assert_eq!(named_bytes, bytes);
            assert_eq!(
                (
                    named.st_dev,
                    named.st_ino,
                    named.st_uid,
                    named.st_mode,
                    named.st_nlink,
                    named.st_size as u64
                ),
                instance
            );
        }
    }
    let observed = FreshInstanceCommitObservation {
        root: fresh_instance_front_descriptor(directory, true),
        records: fresh_instance_front_descriptor(&records, true),
        catalog: (
            catalog_stat.st_dev,
            catalog_stat.st_ino,
            catalog_stat.st_uid,
            catalog_stat.st_mode,
            catalog_stat.st_nlink,
            catalog_stat.st_size as u64,
        ),
        instance,
        catalog_bytes,
    };
    FRESH_INSTANCE_COMMIT_OBSERVATION.with(|seen| {
        assert!(seen.borrow_mut().replace(observed).is_none());
    });
    FRESH_INSTANCE_COMMIT_FAILURE.with(|pending| pending.set(None));
    Err(io::Error::from_raw_os_error(libc::EIO))
}

pub(super) fn before_fresh_instance_noreplace_rename(
    directory: &OwnedFd,
    file: &File,
    bytes: &[u8],
) -> io::Result<()> {
    before_fresh_instance_commit(
        FreshInstanceCommitFault::NoReplaceRename,
        directory,
        file,
        bytes,
    )
}

pub(super) fn before_fresh_instance_root_directory_sync(
    directory: &OwnedFd,
    file: &File,
    bytes: &[u8],
) -> io::Result<()> {
    before_fresh_instance_commit(
        FreshInstanceCommitFault::RootDirectorySync,
        directory,
        file,
        bytes,
    )
}

struct FreshInstanceCommitFailure;

impl FreshInstanceCommitFailure {
    fn arm(point: FreshInstanceCommitFault) -> Self {
        assert!(!FAIL_NEXT_TEMPORARY_SYNC.with(Cell::get));
        assert!(TERMINAL_METADATA_FAILURE.with(|pending| pending.get().is_none()));
        assert!(!FAIL_NEXT_CATALOG_TEMPORARY_SYNC.with(Cell::get));
        assert!(!FAIL_NEXT_INITIAL_RECORD_RENAME.with(Cell::get));
        assert!(INITIAL_RECORD_PERSISTENCE_FAILURE.with(|pending| pending.get().is_none()));
        assert!(CATALOG_WRITE_RENAME_FAILURE.with(|pending| pending.get().is_none()));
        assert!(FRESH_CATALOG_COMMIT_FAILURE.with(|pending| pending.get().is_none()));
        assert!(FRESH_INSTANCE_FRONT_FAILURE.with(|pending| pending.get().is_none()));
        assert!(FRESH_INSTANCE_FRONT_OBSERVATION.with(|seen| seen.borrow().is_none()));
        assert!(FRESH_INSTANCE_COMMIT_OBSERVATION.with(|seen| seen.borrow().is_none()));
        assert!(FRESH_INSTANCE_COMMIT_FAILURE
            .with(|pending| pending.replace(Some(point)))
            .is_none());
        Self
    }

    fn pending(&self) -> bool {
        FRESH_INSTANCE_COMMIT_FAILURE.with(|pending| pending.get().is_some())
    }
}

impl Drop for FreshInstanceCommitFailure {
    fn drop(&mut self) {
        FRESH_INSTANCE_COMMIT_FAILURE.with(|pending| pending.set(None));
        FRESH_INSTANCE_COMMIT_OBSERVATION.with(|seen| seen.borrow_mut().take());
    }
}

fn fresh_instance_commit_new_state(label: &str) -> PathBuf {
    let root = PathBuf::from(
        std::env::var_os("HEARTHRUN_ARTIFACT_TEST_ROOT")
            .expect("set HEARTHRUN_ARTIFACT_TEST_ROOT to the dedicated capped tmpfs"),
    );
    assert!(root.is_absolute() && root.canonicalize().unwrap() == root);
    let uid = rustix::process::geteuid().as_raw();
    let mount = open_root(&root, uid).unwrap();
    let space = fs::fstatvfs(&mount).unwrap();
    assert_ne!(uid, 0);
    assert_eq!(fs::fstatfs(&mount).unwrap().f_type as u64, 0x0102_1994);
    assert!((1..=128 * 1024 * 1024).contains(&(space.f_blocks * space.f_frsize)));
    assert!(FRESH_INSTANCE_COMMIT_FAILURE.with(|pending| pending.get().is_none()));
    assert!(FRESH_INSTANCE_COMMIT_OBSERVATION.with(|seen| seen.borrow().is_none()));
    let state = root.join(format!(
        "fresh-instance-commit-{label}-{}",
        random_id().unwrap()
    ));
    std::fs::DirBuilder::new()
        .mode(0o700)
        .create(&state)
        .unwrap();
    fresh_catalog_front_owned(&state, true);
    assert!(fresh_catalog_front_names(&state).is_empty());
    state
}

#[test]
fn fresh_instance_commit_noreplace_rename_eio_preserves_synced_temporary_and_refuses_startup() {
    observe_fresh_instance_commit_error(FreshInstanceCommitFault::NoReplaceRename);
}

#[test]
fn fresh_instance_commit_root_sync_eio_preserves_named_instance_and_requires_startup_resync() {
    observe_fresh_instance_commit_error(FreshInstanceCommitFault::RootDirectorySync);
}

fn observe_fresh_instance_commit_error(point: FreshInstanceCommitFault) {
    let state = fresh_instance_commit_new_state(point.label());
    let root_before = fresh_catalog_front_owned(&state, true);
    println!("fresh_instance_commit preflight point={} state=empty startup_attempts=0 admission_attempts=0 result_receipts=0 guest_executions_credited=0", point.label());
    let fault = FreshInstanceCommitFailure::arm(point);
    let outcome = Store::open(&state);
    let pending = fault.pending();
    assert!(
        !pending,
        "actual fresh instance commit seam was not reached"
    );
    let observed = FRESH_INSTANCE_COMMIT_OBSERVATION
        .with(|seen| seen.borrow_mut().take())
        .expect("fresh instance commit seam did not record owned descriptors");
    drop(fault);
    let error = outcome
        .err()
        .expect("failed fresh instance commit returned a Store");
    assert_eq!(error.kind, ErrorKind::IoUncertain);
    assert_eq!(error.message, point.diagnostic());
    assert_eq!(
        error.io_error().and_then(io::Error::raw_os_error),
        Some(libc::EIO)
    );

    let records = state.join(RECORDS_NAME);
    let lock = state.join(LOCK_NAME);
    let catalog = records.join(CATALOG_NAME);
    let names = fresh_catalog_front_names(&state);
    assert_eq!(names.len(), 3);
    let retained = match point {
        FreshInstanceCommitFault::NoReplaceRename => {
            assert_eq!(&names[1..], [RECORDS_NAME, LOCK_NAME]);
            let id = names[0]
                .strip_prefix(".tmp-")
                .and_then(|name| name.strip_suffix(".json"))
                .expect("rename failure did not retain root temporary");
            assert_eq!(id.len(), 32);
            assert!(id
                .bytes()
                .all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f')));
            fresh_catalog_front_assert_missing(&state.join(INSTANCE_NAME));
            state.join(&names[0])
        }
        FreshInstanceCommitFault::RootDirectorySync => {
            assert_eq!(names, [INSTANCE_NAME, RECORDS_NAME, LOCK_NAME]);
            state.join(INSTANCE_NAME)
        }
    };
    assert_eq!(fresh_catalog_front_names(&records), [CATALOG_NAME]);
    let paths = [&state, &lock, &records, &catalog, &retained];
    let identities =
        paths.map(|path| fresh_catalog_front_owned(path, path == &state || path == &records));
    assert_eq!(identities[0], observed.root);
    assert_eq!(identities[2], observed.records);
    assert_eq!(identities[3], observed.catalog);
    assert_eq!(identities[4], observed.instance);
    assert_eq!(
        (identities[0].0, identities[0].1),
        (root_before.0, root_before.1)
    );
    let lock_bytes = std::fs::read(&lock).unwrap();
    assert!(lock_bytes.is_empty());
    let catalog_bytes = std::fs::read(&catalog).unwrap();
    assert_eq!(catalog_bytes, observed.catalog_bytes);
    let instance_id = fresh_catalog_front_empty_document(&catalog_bytes);
    let retained_bytes = std::fs::read(&retained).unwrap();
    assert_eq!(retained_bytes.len(), 56);
    assert_eq!(
        retained_bytes,
        format!("{{\"v\":1,\"instance_id\":\"{instance_id}\"}}").as_bytes()
    );
    let assert_preserved = || {
        assert_eq!(fresh_catalog_front_names(&state), names);
        assert_eq!(fresh_catalog_front_names(&records), [CATALOG_NAME]);
        for (path, identity) in paths.into_iter().zip(identities) {
            assert_eq!(
                fresh_catalog_front_owned(path, path == &state || path == &records),
                identity
            );
        }
        assert_eq!(std::fs::read(&lock).unwrap(), lock_bytes);
        assert_eq!(std::fs::read(&catalog).unwrap(), catalog_bytes);
        assert_eq!(std::fs::read(&retained).unwrap(), retained_bytes);
        if point == FreshInstanceCommitFault::NoReplaceRename {
            fresh_catalog_front_assert_missing(&state.join(INSTANCE_NAME));
        }
        for absent in ["results", "scratch", "never-launcher", "never-doctor"] {
            fresh_catalog_front_assert_missing(&state.join(absent));
        }
    };
    assert_preserved();

    match point {
        FreshInstanceCommitFault::NoReplaceRename => {
            use crate::scheduler::{Config, Scheduler};
            let mut calls = 0;
            let refused = Store::open_with_directory_sync(&state, |_| {
                calls += 1;
                panic!("startup resync preceded missing-instance refusal")
            })
            .err()
            .expect("partial instance commit accepted on reopen");
            assert_eq!(calls, 0);
            assert_eq!(refused.kind, ErrorKind::MissingData);
            assert_eq!(
                refused.message,
                "instance or records directory is missing; refusing reinitialization"
            );
            assert!(refused.io_error().is_none());
            assert_preserved();
            let refused = Scheduler::open(Config {
                state: state.clone(),
                root: None,
                launcher: state.join("never-launcher"),
                doctor: state.join("never-doctor"),
            })
            .err()
            .expect("Scheduler accepted partial instance commit");
            let refused = refused
                .downcast_ref::<StoreError>()
                .expect("Store refusal did not precede scratch/doctor/recovery");
            assert_eq!(refused.kind, ErrorKind::MissingData);
            assert_eq!(
                refused.message,
                "instance or records directory is missing; refusing reinitialization"
            );
            assert!(refused.io_error().is_none());
            assert_preserved();
            println!("fresh_instance_commit fault={} modeled_errno=EIO instance_file_sync=real instance_rename=not_reached temporary=exact_56_byte_instance instance_name=absent catalog=exact_69_byte_empty_document initial_store_returned=false startup_refusal=MissingData startup_resync_calls=0 scheduler_refusal=StoreError_MissingData retained=owned_byte_inode_preserved admission_attempts=0 result_receipts=0 guest_executions_credited=0", point.label());
        }
        FreshInstanceCommitFault::RootDirectorySync => {
            let directories = [identities[2], identities[0]];
            let diagnostics = [
                "cannot sync recovered records directory",
                "cannot sync recovered state root",
            ];
            for (index, diagnostic) in diagnostics.iter().enumerate() {
                let mut calls = 0;
                let refused = Store::open_with_directory_sync(&state, |fd| {
                    assert_eq!(
                        fresh_instance_front_descriptor(fd, true),
                        directories[calls]
                    );
                    calls += 1;
                    if calls == index + 1 {
                        Err(rustix::io::Errno::IO)
                    } else {
                        fs::fsync(fd)
                    }
                })
                .err()
                .expect("startup accepted instance without required resync");
                assert_eq!(calls, index + 1);
                assert_eq!(refused.kind, ErrorKind::IoUncertain);
                assert_eq!(refused.message, *diagnostic);
                assert_eq!(
                    refused.io_error().and_then(io::Error::raw_os_error),
                    Some(libc::EIO)
                );
                assert_preserved();
            }
            let mut calls = 0;
            let reopened = Store::open_with_directory_sync(&state, |fd| {
                assert_eq!(
                    fresh_instance_front_descriptor(fd, true),
                    directories[calls]
                );
                calls += 1;
                fs::fsync(fd)
            })
            .unwrap();
            assert_eq!(calls, 2);
            assert_eq!(reopened.instance_id(), instance_id);
            assert!(!reopened.is_frozen());
            assert!(reopened.records().unwrap().is_empty());
            let submission = Submission {
                request_id: "1".repeat(32),
                profile_id: "example".into(),
                stage_id: "3".repeat(32),
                argv: vec!["empty".into()],
                wall_ms: 1000,
            };
            assert_eq!(reopened.lookup_request(&submission).unwrap(), None);
            assert_preserved();
            drop(reopened);
            assert_preserved();
            println!("fresh_instance_commit fault={} modeled_errno=EIO instance_file_sync=real instance_rename=real_noreplace_completed temporary=absent instance_name=exact_56_byte_instance catalog=exact_69_byte_empty_document initial_store_returned=false startup_sync_failures=refused_records_and_root later_startup_resync_calls=2 later_startup_resync=real_ordered_records_root reopened_store=empty retry=absent retained=owned_byte_inode_preserved admission_attempts=0 result_receipts=0 guest_executions_credited=0", point.label());
        }
    }
}

// Fresh lock persistence only. The two created-lock seams run after production
// owned-file validation, exclusive flock and named-inode validation. No test
// competes for the flock, unlinks the lock, or changes any permission.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum FreshLockPersistencePoint {
    FileSync,
    RootSync,
}

impl FreshLockPersistencePoint {
    fn label(self) -> &'static str {
        match self {
            Self::FileSync => "file_sync_before_syscall",
            Self::RootSync => "root_sync_before_syscall",
        }
    }

    fn diagnostic(self) -> &'static str {
        match self {
            Self::FileSync => "cannot sync state lock",
            Self::RootSync => "cannot sync state lock directory",
        }
    }
}

type FreshLockPersistenceIdentity = (u64, u64, u32, u32, u64, u64);

#[derive(Clone, Debug)]
struct FreshLockPersistenceObservation {
    point: FreshLockPersistencePoint,
    root: FreshLockPersistenceIdentity,
    lock: FreshLockPersistenceIdentity,
}

thread_local! {
    static FRESH_LOCK_PERSISTENCE_ACTIVE: Cell<bool> = const { Cell::new(false) };
    static FRESH_LOCK_PERSISTENCE_FAILURE: Cell<Option<FreshLockPersistencePoint>> = const { Cell::new(None) };
    static FRESH_LOCK_PERSISTENCE_OBSERVATIONS: std::cell::RefCell<Vec<FreshLockPersistenceObservation>> = const { std::cell::RefCell::new(Vec::new()) };
}

fn fresh_lock_persistence_assert_held(fd: &OwnedFd) {
    use std::os::fd::AsRawFd;

    // Read-only kernel observation of this exact open file description. Opening
    // another descriptor and trying LOCK_EX is deliberately unnecessary here.
    // Missing proc fdinfo/lock reporting fails explicitly; it is never skipped.
    let info = std::fs::read_to_string(format!("/proc/self/fdinfo/{}", fd.as_raw_fd()))
        .expect("fresh lock observation requires readable kernel fdinfo");
    let inode = fs::fstat(fd).unwrap().st_ino;
    let reported_inode = info
        .lines()
        .find_map(|line| line.strip_prefix("ino:\t"))
        .expect("kernel fdinfo did not report the lock inode")
        .trim()
        .parse::<u64>()
        .unwrap();
    assert_eq!(reported_inode, inode);
    let locks: Vec<_> = info
        .lines()
        .filter(|line| line.starts_with("lock:"))
        .collect();
    assert_eq!(locks.len(), 1, "exact lock descriptor lacks one held flock");
    let fields: Vec<_> = locks[0].split_whitespace().collect();
    assert_eq!(fields.len(), 9);
    assert_eq!(&fields[2..5], &["FLOCK", "ADVISORY", "WRITE"]);
    assert_eq!(fields[5].parse::<u32>().unwrap(), std::process::id());
    assert_eq!(
        fields[6]
            .rsplit(':')
            .next()
            .unwrap()
            .parse::<u64>()
            .unwrap(),
        inode
    );
    assert_eq!(&fields[7..9], &["0", "EOF"]);
}

fn before_fresh_lock_persistence_sync(
    point: FreshLockPersistencePoint,
    directory: &OwnedFd,
    lock: &OwnedFd,
) -> io::Result<()> {
    if !FRESH_LOCK_PERSISTENCE_ACTIVE.with(Cell::get) {
        return Ok(());
    }
    let root = fresh_instance_front_descriptor(directory, true);
    let lock_identity = fresh_instance_front_descriptor(lock, false);
    assert_eq!(lock_identity.5, 0);
    let named = fs::statat(directory, LOCK_NAME, AtFlags::SYMLINK_NOFOLLOW).unwrap();
    assert_eq!(
        (
            named.st_dev,
            named.st_ino,
            named.st_uid,
            named.st_mode,
            named.st_nlink,
            named.st_size as u64,
        ),
        lock_identity
    );
    let mut entries = Dir::read_from(directory).unwrap();
    let mut names = Vec::new();
    while let Some(entry) = entries.read() {
        let entry = entry.unwrap();
        let name = entry.file_name().to_bytes();
        if name != b"." && name != b".." {
            names.push(name.to_vec());
        }
    }
    assert_eq!(names, [b"supervisor.lock".to_vec()]);
    fresh_lock_persistence_assert_held(lock);
    FRESH_LOCK_PERSISTENCE_OBSERVATIONS.with(|seen| {
        let mut seen = seen.borrow_mut();
        let expected = if seen.is_empty() {
            FreshLockPersistencePoint::FileSync
        } else {
            assert_eq!(seen.len(), 1, "unexpected extra created-lock sync seam");
            assert_eq!(seen[0].root, root);
            assert_eq!(seen[0].lock, lock_identity);
            FreshLockPersistencePoint::RootSync
        };
        assert_eq!(point, expected);
        seen.push(FreshLockPersistenceObservation {
            point,
            root,
            lock: lock_identity,
        });
    });
    if FRESH_LOCK_PERSISTENCE_FAILURE.with(|pending| pending.get() == Some(point)) {
        FRESH_LOCK_PERSISTENCE_FAILURE.with(|pending| pending.set(None));
        return Err(io::Error::from_raw_os_error(libc::EIO));
    }
    Ok(())
}

pub(super) fn before_fresh_lock_file_sync(directory: &OwnedFd, lock: &OwnedFd) -> io::Result<()> {
    before_fresh_lock_persistence_sync(FreshLockPersistencePoint::FileSync, directory, lock)
}

pub(super) fn before_fresh_lock_root_sync(directory: &OwnedFd, lock: &OwnedFd) -> io::Result<()> {
    before_fresh_lock_persistence_sync(FreshLockPersistencePoint::RootSync, directory, lock)
}

struct FreshLockPersistenceHarness;

impl FreshLockPersistenceHarness {
    fn arm(point: Option<FreshLockPersistencePoint>) -> Self {
        assert!(!FAIL_NEXT_TEMPORARY_SYNC.with(Cell::get));
        assert!(TERMINAL_METADATA_FAILURE.with(|pending| pending.get().is_none()));
        assert!(!FAIL_NEXT_CATALOG_TEMPORARY_SYNC.with(Cell::get));
        assert!(!FAIL_NEXT_INITIAL_RECORD_RENAME.with(Cell::get));
        assert!(INITIAL_RECORD_PERSISTENCE_FAILURE.with(|pending| pending.get().is_none()));
        assert!(CATALOG_WRITE_RENAME_FAILURE.with(|pending| pending.get().is_none()));
        assert!(FRESH_CATALOG_COMMIT_FAILURE.with(|pending| pending.get().is_none()));
        assert!(FRESH_INSTANCE_FRONT_FAILURE.with(|pending| pending.get().is_none()));
        assert!(FRESH_INSTANCE_COMMIT_FAILURE.with(|pending| pending.get().is_none()));
        assert!(FRESH_INSTANCE_FRONT_OBSERVATION.with(|seen| seen.borrow().is_none()));
        assert!(FRESH_INSTANCE_COMMIT_OBSERVATION.with(|seen| seen.borrow().is_none()));
        assert!(!FRESH_LOCK_PERSISTENCE_ACTIVE.with(|active| active.replace(true)));
        assert!(FRESH_LOCK_PERSISTENCE_FAILURE
            .with(|pending| pending.replace(point))
            .is_none());
        assert!(FRESH_LOCK_PERSISTENCE_OBSERVATIONS.with(|seen| seen.borrow().is_empty()));
        Self
    }

    fn observations(&self) -> Vec<FreshLockPersistenceObservation> {
        FRESH_LOCK_PERSISTENCE_OBSERVATIONS.with(|seen| seen.borrow().clone())
    }
}

impl Drop for FreshLockPersistenceHarness {
    fn drop(&mut self) {
        FRESH_LOCK_PERSISTENCE_FAILURE.with(|pending| pending.set(None));
        FRESH_LOCK_PERSISTENCE_OBSERVATIONS.with(|seen| seen.borrow_mut().clear());
        FRESH_LOCK_PERSISTENCE_ACTIVE.with(|active| active.set(false));
    }
}

fn fresh_lock_persistence_new_state(label: &str) -> PathBuf {
    let root = PathBuf::from(
        std::env::var_os("HEARTHRUN_ARTIFACT_TEST_ROOT")
            .expect("set HEARTHRUN_ARTIFACT_TEST_ROOT to the dedicated capped tmpfs"),
    );
    assert!(root.is_absolute() && root.canonicalize().unwrap() == root);
    let uid = rustix::process::geteuid().as_raw();
    let mount = open_root(&root, uid).unwrap();
    let space = fs::fstatvfs(&mount).unwrap();
    assert_ne!(uid, 0);
    assert_eq!(fs::fstatfs(&mount).unwrap().f_type as u64, 0x0102_1994);
    assert!((1..=128 * 1024 * 1024).contains(&(space.f_blocks * space.f_frsize)));
    assert!(!FRESH_LOCK_PERSISTENCE_ACTIVE.with(Cell::get));
    assert!(FRESH_LOCK_PERSISTENCE_FAILURE.with(|pending| pending.get().is_none()));
    assert!(FRESH_LOCK_PERSISTENCE_OBSERVATIONS.with(|seen| seen.borrow().is_empty()));
    let state = root.join(format!(
        "fresh-lock-persistence-{label}-{}",
        random_id().unwrap()
    ));
    std::fs::DirBuilder::new()
        .mode(0o700)
        .create(&state)
        .unwrap();
    fresh_catalog_front_owned(&state, true);
    assert!(fresh_catalog_front_names(&state).is_empty());
    state
}

fn fresh_lock_persistence_assert_lock_only(
    state: &Path,
    root: FreshLockPersistenceIdentity,
    lock: FreshLockPersistenceIdentity,
) {
    assert_eq!(fresh_catalog_front_names(state), [LOCK_NAME]);
    assert_eq!(fresh_catalog_front_owned(state, true), root);
    assert_eq!(
        fresh_catalog_front_owned(&state.join(LOCK_NAME), false),
        lock
    );
    assert!(std::fs::read(state.join(LOCK_NAME)).unwrap().is_empty());
    for absent in [
        RECORDS_NAME,
        INSTANCE_NAME,
        CATALOG_NAME,
        "results",
        "scratch",
        "never-launcher",
        "never-doctor",
    ] {
        fresh_catalog_front_assert_missing(&state.join(absent));
    }
}

fn fresh_lock_persistence_assert_initialized(
    state: &Path,
    store: &Store,
    root: FreshLockPersistenceIdentity,
    lock: FreshLockPersistenceIdentity,
) {
    assert_eq!(
        fresh_catalog_front_names(state),
        [INSTANCE_NAME, RECORDS_NAME, LOCK_NAME]
    );
    let current_root = fresh_catalog_front_owned(state, true);
    // Initialization changes directory size/link count, never root identity.
    assert_eq!(
        (
            current_root.0,
            current_root.1,
            current_root.2,
            current_root.3
        ),
        (root.0, root.1, root.2, root.3)
    );
    assert_eq!(
        fresh_catalog_front_owned(&state.join(LOCK_NAME), false),
        lock
    );
    assert_eq!(fresh_instance_front_descriptor(&store.lock, false), lock);
    fresh_lock_persistence_assert_held(&store.lock);
    assert!(std::fs::read(state.join(LOCK_NAME)).unwrap().is_empty());
    let records = state.join(RECORDS_NAME);
    fresh_catalog_front_owned(&records, true);
    assert_eq!(fresh_catalog_front_names(&records), [CATALOG_NAME]);
    fresh_catalog_front_owned(&records.join(CATALOG_NAME), false);
    fresh_catalog_front_owned(&state.join(INSTANCE_NAME), false);
    let instance_id = store.instance_id();
    assert_eq!(instance_id.len(), 32);
    assert!(instance_id
        .bytes()
        .all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f')));
    // Independent exact schema and bytes; do not call the metadata encoder.
    assert_eq!(
        std::fs::read(records.join(CATALOG_NAME)).unwrap(),
        format!("{{\"v\":1,\"instance_id\":\"{instance_id}\",\"entries\":[]}}").as_bytes()
    );
    assert_eq!(
        std::fs::read(state.join(INSTANCE_NAME)).unwrap(),
        format!("{{\"v\":1,\"instance_id\":\"{instance_id}\"}}").as_bytes()
    );
    assert!(store.records().unwrap().is_empty());
    assert!(!store.is_frozen());
    let submission = Submission {
        request_id: "1".repeat(32),
        profile_id: "example".into(),
        stage_id: "3".repeat(32),
        argv: vec!["empty".into()],
        wall_ms: 1000,
    };
    assert_eq!(store.lookup_request(&submission).unwrap(), None);
    for absent in ["results", "scratch", "never-launcher", "never-doctor"] {
        fresh_catalog_front_assert_missing(&state.join(absent));
    }
}

#[test]
fn fresh_lock_persistence_file_sync_eio_leaves_only_lock_and_retry_initializes() {
    observe_fresh_lock_persistence_failure(FreshLockPersistencePoint::FileSync);
}

#[test]
fn fresh_lock_persistence_root_sync_eio_leaves_only_lock_and_retry_initializes() {
    observe_fresh_lock_persistence_failure(FreshLockPersistencePoint::RootSync);
}

fn observe_fresh_lock_persistence_failure(point: FreshLockPersistencePoint) {
    let state = fresh_lock_persistence_new_state(point.label());
    let root_before = fresh_catalog_front_owned(&state, true);
    println!("fresh_lock_persistence preflight point={} state=empty startup_attempts=0 admission_attempts=0 result_receipts=0 guest_executions_credited=0", point.label());
    let harness = FreshLockPersistenceHarness::arm(Some(point));
    let mut initial_startup_syncs = 0;
    let outcome = Store::open_with_directory_sync(&state, |fd| {
        initial_startup_syncs += 1;
        fs::fsync(fd)
    });
    let observed = harness.observations();
    let pending = FRESH_LOCK_PERSISTENCE_FAILURE.with(|pending| pending.get().is_some());
    drop(harness);
    assert!(
        !pending && !observed.is_empty(),
        "FRESH_LOCK_PERSISTENCE_EXPECTED_RED_SEAM_NOT_REACHED"
    );
    let expected_points = match point {
        FreshLockPersistencePoint::FileSync => vec![FreshLockPersistencePoint::FileSync],
        FreshLockPersistencePoint::RootSync => vec![
            FreshLockPersistencePoint::FileSync,
            FreshLockPersistencePoint::RootSync,
        ],
    };
    assert_eq!(
        observed.iter().map(|seen| seen.point).collect::<Vec<_>>(),
        expected_points
    );
    assert_eq!(initial_startup_syncs, 0);
    let error = outcome
        .err()
        .expect("fresh lock persistence failure returned a Store");
    assert_eq!(error.kind, ErrorKind::IoUncertain);
    assert_eq!(error.message, point.diagnostic());
    assert_eq!(
        error.io_error().and_then(io::Error::raw_os_error),
        Some(libc::EIO)
    );
    let root = observed[0].root;
    let lock = observed[0].lock;
    assert_eq!(
        (root.0, root.1, root.2, root.3),
        (root_before.0, root_before.1, root_before.2, root_before.3)
    );
    fresh_lock_persistence_assert_lock_only(&state, root, lock);

    // Clearing the one-shot seam permits normal initialization. The existing
    // lock branch does NOT separately fsync the lock file. Production metadata
    // writes/fsyncs and the final records/root startup fsyncs still run normally.
    let retry_observer = FreshLockPersistenceHarness::arm(None);
    let mut retry_syncs = 0;
    let store = Store::open_with_directory_sync(&state, |fd| {
        assert!(retry_syncs < 2);
        let expected = if retry_syncs == 0 {
            fresh_catalog_front_owned(&state.join(RECORDS_NAME), true)
        } else {
            fresh_catalog_front_owned(&state, true)
        };
        assert_eq!(fresh_instance_front_descriptor(fd, true), expected);
        assert_eq!(
            fresh_catalog_front_owned(&state.join(LOCK_NAME), false),
            lock
        );
        retry_syncs += 1;
        fs::fsync(fd)
    })
    .unwrap();
    assert_eq!(retry_syncs, 2);
    assert!(retry_observer.observations().is_empty());
    drop(retry_observer);
    fresh_lock_persistence_assert_initialized(&state, &store, root, lock);
    println!("fresh_lock_persistence fault={} modeled_errno=EIO initial_store_returned=false initial_startup_resync_calls=0 retained=exact_owned_empty_lock_inode flock_at_failure=kernel_fdinfo_readonly retry_store_returned=true retry_lock_identity=same retry_created_lock_seams=0 retry_existing_lock_file_resync=not_performed final_startup_resync_calls=2 final_startup_resync=real_ordered_records_root records=empty retry_lookup=absent scratch=absent results=absent admission_attempts=0 result_receipts=0 guest_executions_credited=0", point.label());
}

#[test]
fn fresh_lock_persistence_success_control_initializes_and_reopens() {
    let state = fresh_lock_persistence_new_state("success-control");
    println!("fresh_lock_persistence preflight point=success-control state=empty startup_attempts=0 admission_attempts=0 result_receipts=0 guest_executions_credited=0");
    let harness = FreshLockPersistenceHarness::arm(None);
    let store = Store::open(&state).unwrap();
    let observed = harness.observations();
    drop(harness);
    assert!(
        !observed.is_empty(),
        "FRESH_LOCK_PERSISTENCE_EXPECTED_RED_SEAM_NOT_REACHED"
    );
    assert_eq!(
        observed.iter().map(|seen| seen.point).collect::<Vec<_>>(),
        [
            FreshLockPersistencePoint::FileSync,
            FreshLockPersistencePoint::RootSync,
        ]
    );
    let root = observed[0].root;
    let lock = observed[0].lock;
    fresh_lock_persistence_assert_initialized(&state, &store, root, lock);
    let records = state.join(RECORDS_NAME);
    let lock_path = state.join(LOCK_NAME);
    let instance_path = state.join(INSTANCE_NAME);
    let catalog_path = records.join(CATALOG_NAME);
    let paths = [&state, &lock_path, &records, &instance_path, &catalog_path];
    let identities =
        paths.map(|path| fresh_catalog_front_owned(path, path == &state || path == &records));
    let catalog_bytes = std::fs::read(records.join(CATALOG_NAME)).unwrap();
    let instance_bytes = std::fs::read(state.join(INSTANCE_NAME)).unwrap();
    let instance_id = store.instance_id().to_owned();
    drop(store);
    let reopen_observer = FreshLockPersistenceHarness::arm(None);
    let mut reopen_syncs = 0;
    let store = Store::open_with_directory_sync(&state, |fd| {
        assert!(reopen_syncs < 2);
        let expected = [identities[2], identities[0]][reopen_syncs];
        assert_eq!(fresh_instance_front_descriptor(fd, true), expected);
        reopen_syncs += 1;
        fs::fsync(fd)
    })
    .unwrap();
    assert_eq!(reopen_syncs, 2);
    assert!(reopen_observer.observations().is_empty());
    drop(reopen_observer);
    assert_eq!(store.instance_id(), instance_id);
    fresh_lock_persistence_assert_initialized(&state, &store, root, lock);
    for (path, identity) in paths.into_iter().zip(identities) {
        assert_eq!(
            fresh_catalog_front_owned(path, path == &state || path == &records),
            identity
        );
    }
    assert_eq!(
        std::fs::read(records.join(CATALOG_NAME)).unwrap(),
        catalog_bytes
    );
    assert_eq!(
        std::fs::read(state.join(INSTANCE_NAME)).unwrap(),
        instance_bytes
    );
    println!("fresh_lock_persistence success_control fresh_store_returned=true created_lock_seams=2 created_file_and_root_sync=real reopen_store_returned=true reopen_created_lock_seams=0 reopen_existing_lock_file_resync=not_performed final_startup_resync_calls=2 final_startup_resync=real_ordered_records_root lock_identity=same catalog_instance=exact_preserved_empty_documents records=empty retry_lookup=absent scratch=absent results=absent admission_attempts=0 result_receipts=0 guest_executions_credited=0");
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum CreateBoundaryFault {
    Lock,
    RecordsDir,
    Temporary,
}

thread_local! {
    static CREATE_BOUNDARY_FAULT: Cell<Option<CreateBoundaryFault>> = const { Cell::new(None) };
}

fn consume_create_boundary(point: CreateBoundaryFault) -> io::Result<()> {
    let hit = CREATE_BOUNDARY_FAULT.with(|slot| {
        if slot.get() == Some(point) {
            slot.set(None);
            true
        } else {
            false
        }
    });
    if hit {
        Err(io::Error::from_raw_os_error(libc::EIO))
    } else {
        Ok(())
    }
}

pub(super) fn before_lock_create() -> io::Result<()> {
    consume_create_boundary(CreateBoundaryFault::Lock)
}

pub(super) fn before_records_dir_create() -> io::Result<()> {
    consume_create_boundary(CreateBoundaryFault::RecordsDir)
}

pub(super) fn before_temporary_create(_final_name: &str) -> io::Result<()> {
    consume_create_boundary(CreateBoundaryFault::Temporary)
}

struct CreateBoundaryGuard;

impl CreateBoundaryGuard {
    fn arm(point: CreateBoundaryFault) -> Self {
        assert!(CREATE_BOUNDARY_FAULT
            .with(|slot| slot.replace(Some(point)))
            .is_none());
        Self
    }

    fn pending(&self) -> bool {
        CREATE_BOUNDARY_FAULT.with(|slot| slot.get().is_some())
    }
}

impl Drop for CreateBoundaryGuard {
    fn drop(&mut self) {
        CREATE_BOUNDARY_FAULT.with(|slot| slot.set(None));
    }
}

#[test]
fn store_temporary_create_eio_preserves_state_and_allows_reopen() {
    let state = fresh_lock_persistence_new_state("temp-create");
    let mut store = Store::open(&state).unwrap();
    let publisher = Publisher::open(&state).unwrap();
    let prior = checkpoint(&mut store, &publisher, 'a', '1', b"prior verified bytes");
    store.write(&prior).unwrap();
    let candidate = checkpoint(&mut store, &publisher, 'b', '2', b"candidate bundle bytes");
    let records = state.join(RECORDS_NAME);
    let named = records.join(format!("{}.json", candidate.job_id));
    let before_named = std::fs::read(&named).unwrap();
    let before_catalog = std::fs::read(records.join(CATALOG_NAME)).unwrap();

    let guard = CreateBoundaryGuard::arm(CreateBoundaryFault::Temporary);
    let error = store
        .write(&candidate)
        .expect_err("modeled temporary-create EIO acknowledged write");
    assert!(!guard.pending(), "temporary-create fault seam not reached");
    drop(guard);
    assert_eq!(error.kind, ErrorKind::IoUncertain);
    assert_eq!(
        error.message,
        "cannot exclusively create metadata temporary"
    );
    assert_eq!(
        error.io_error().and_then(io::Error::raw_os_error),
        Some(libc::EIO)
    );
    assert!(store.is_frozen());
    assert_eq!(std::fs::read(&named).unwrap(), before_named);
    assert_eq!(
        std::fs::read(records.join(CATALOG_NAME)).unwrap(),
        before_catalog
    );
    assert!(!std::fs::read_dir(&records).unwrap().any(|entry| entry
        .unwrap()
        .file_name()
        .to_string_lossy()
        .starts_with(".tmp-")));
    assert_eq!(
        store.write(&candidate).unwrap_err().message,
        "journal is frozen after an earlier persistence failure"
    );
    assert_eq!(
        publisher
            .read_stream(
                &prior.job_id,
                prior.result_digest.as_deref().unwrap(),
                Stream::Stdout
            )
            .unwrap(),
        b"prior verified bytes"
    );
    drop(publisher);
    drop(store);

    let mut reopened = Store::open(&state).unwrap();
    assert!(!reopened.is_frozen());
    reopened.write(&candidate).unwrap();
    let loaded = reopened.records().unwrap();
    assert_eq!(loaded, vec![prior, candidate]);
    println!("create_boundary fault=store_temporary_create modeled_errno=EIO temp_absent=true frozen=true reopen_and_write=verified");
}

#[test]
fn store_records_dir_create_eio_refuses_open_and_allows_retry() {
    let state = fresh_lock_persistence_new_state("records-dir-create");
    let guard = CreateBoundaryGuard::arm(CreateBoundaryFault::RecordsDir);
    let error = Store::open(&state)
        .err()
        .expect("modeled records-dir-create EIO returned Store");
    assert!(
        !guard.pending(),
        "records-dir-create fault seam not reached"
    );
    drop(guard);
    assert_eq!(error.kind, ErrorKind::IoUncertain);
    assert_eq!(error.message, "cannot create records directory");
    assert_eq!(
        error.io_error().and_then(io::Error::raw_os_error),
        Some(libc::EIO)
    );
    assert_eq!(fresh_catalog_front_names(&state), [LOCK_NAME]);
    assert!(!state.join(RECORDS_NAME).exists());
    assert!(!state.join(INSTANCE_NAME).exists());

    let store = Store::open(&state).unwrap();
    assert!(store.records().unwrap().is_empty());
    assert!(state.join(RECORDS_NAME).is_dir());
    assert!(state.join(INSTANCE_NAME).is_file());
    println!("create_boundary fault=store_records_dir_create modeled_errno=EIO records_absent=true retry_open=verified");
}

#[test]
fn store_lock_create_eio_refuses_open_and_allows_retry() {
    let state = fresh_lock_persistence_new_state("lock-create");
    let guard = CreateBoundaryGuard::arm(CreateBoundaryFault::Lock);
    let error = Store::open(&state)
        .err()
        .expect("modeled lock-create EIO returned Store");
    assert!(!guard.pending(), "lock-create fault seam not reached");
    drop(guard);
    assert_eq!(error.kind, ErrorKind::IoUncertain);
    assert_eq!(error.message, "cannot create state lock");
    assert_eq!(
        error.io_error().and_then(io::Error::raw_os_error),
        Some(libc::EIO)
    );
    assert!(fresh_catalog_front_names(&state).is_empty());

    let store = Store::open(&state).unwrap();
    assert!(store.records().unwrap().is_empty());
    assert!(state.join(LOCK_NAME).is_file());
    println!("create_boundary fault=store_lock_create modeled_errno=EIO lock_absent=true retry_open=verified");
}
