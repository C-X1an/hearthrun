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
