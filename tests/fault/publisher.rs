//! Error injection at persistence sites, compiled only in the verification test build.
use super::*;
use crate::scheduler::{Config, Scheduler};
use crate::server::Reply;
use crate::store::{JobRecord, ObservedExit, Store};
use hearthrun_domain::protocol::{Request, Submission};
use serde_json::json;
use std::fs::{DirBuilder, OpenOptions};
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
use std::path::PathBuf;

const BASELINE: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
const CANDIDATE: &str = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
const SITES: &[(&str, &str)] = &[
    ("stage directory", "cannot create exclusive result stage"),
    (
        "artifact directory",
        "cannot create result artifact directory",
    ),
    ("artifact parent creation", "cannot create artifact parent"),
    ("artifact create", "cannot exclusively create result file"),
    ("artifact copy", "cannot copy exported artifact"),
    ("artifact fsync", "cannot sync exported artifact"),
    ("stdout create", "cannot exclusively create result file"),
    ("stdout write", "cannot write retained stream"),
    ("stdout fsync", "cannot sync retained stream"),
    ("stderr create", "cannot exclusively create result file"),
    ("stderr write", "cannot write retained stream"),
    ("stderr fsync", "cannot sync retained stream"),
    ("metadata create", "cannot exclusively create result file"),
    ("metadata write", "cannot write result metadata"),
    ("metadata fsync", "cannot sync result metadata"),
    (
        "artifact parent fsync",
        "cannot sync artifact parent directory",
    ),
    ("artifact root fsync", "cannot sync artifact root directory"),
    ("stage fsync", "cannot sync prepared result directory"),
    (
        "result rename",
        "cannot atomically publish result without replacement",
    ),
    ("result parent fsync", "cannot sync committed result parent"),
];

fn test_metadata(id: &str) -> Value {
    json!({"v":1,"job_id":id,"status":"SUCCEEDED","cleanup_confirmed":true,
           "policy_sha256":"b".repeat(64),"environment_id":"isolated-publisher-fault-test",
           "exit_code":0,"signal":null,"stdout_truncated":false,"stderr_truncated":false,
           "artifacts":[]})
}

fn private_dir(path: &Path) {
    DirBuilder::new().mode(0o700).create(path).unwrap();
}

#[test]
fn every_result_persistence_error_surfaces_without_a_receipt() {
    let root = PathBuf::from(
        std::env::var_os("HEARTHRUN_ARTIFACT_TEST_ROOT")
            .expect("set HEARTHRUN_ARTIFACT_TEST_ROOT to a dedicated capped tmpfs"),
    );
    assert!(root.is_absolute() && root.canonicalize().unwrap() == root);
    let uid = rustix::process::geteuid().as_raw();
    let parent = open_root(&root, uid).unwrap();
    let limit = fs::fstatvfs(&parent).unwrap();
    assert_eq!(fs::fstatfs(&parent).unwrap().f_type as u64, TMPFS_MAGIC);
    assert!(uid != 0 && (1..=128 * 1024 * 1024).contains(&(limit.f_blocks * limit.f_frsize)));

    let base = root.join(format!("publisher-faults-{}", random_id().unwrap()));
    private_dir(&base);
    let output = base.join("output");
    private_dir(&output);
    let child = output.join("nested");
    private_dir(&child);
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(child.join("synthetic.txt"))
        .unwrap();
    file.write_all(b"synthetic artifact bytes\n").unwrap();
    file.sync_all().unwrap();
    drop(file);

    for (index, &(site, expected_message)) in SITES.iter().enumerate() {
        let state = base.join(format!("case-{index:02}"));
        private_dir(&state);
        let _store = Store::open(&state).unwrap();
        let mut publisher = Publisher::open(&state).unwrap();
        let baseline = publisher
            .commit(BASELINE, test_metadata(BASELINE), None, b"prior", b"")
            .unwrap();
        publisher.fail_at = Some(site);
        let held = fs::open(
            &output,
            OFlags::PATH | OFlags::DIRECTORY | OFlags::CLOEXEC | OFlags::NOFOLLOW,
            Mode::empty(),
        )
        .unwrap();
        let attempt = publisher.commit(
            CANDIDATE,
            test_metadata(CANDIDATE),
            Some(held),
            b"output",
            b"diagnostic",
        );
        let Err(Error::Publication(error)) = attempt else {
            panic!("{site} did not reject publication");
        };
        assert_eq!(error.kind, PublicationKind::IoUncertain);
        assert_eq!(error.message, expected_message);
        assert_eq!(
            error.io_error().and_then(io::Error::raw_os_error),
            Some(libc::EIO)
        );
        assert!(publisher.is_frozen());
        let visible = state.join("results").join(CANDIDATE).exists();
        assert_eq!(visible, site == "result parent fsync");
        assert_eq!(
            publisher
                .read_stream(BASELINE, &baseline.result_digest, Stream::Stdout)
                .unwrap(),
            b"prior"
        );
        // A directory renamed before parent fsync remains an uncommitted candidate.
        // No receipt exists for a caller to journal against either outcome.
        println!("fault={site:?} receipt=false candidate_name_present={visible} prior_result_readable=true");
    }
}

#[test]
fn restart_discards_the_renamed_bundle_without_a_durable_receipt() {
    let env_path = |key: &str| {
        let path = PathBuf::from(std::env::var_os(key).unwrap_or_else(|| panic!("set {key}")));
        assert!(path.is_absolute() && path.canonicalize().unwrap() == path);
        path
    };
    let root = env_path("HEARTHRUN_ARTIFACT_TEST_ROOT");
    let uid = rustix::process::geteuid().as_raw();
    let guarded = open_root(&root, uid).unwrap();
    let space = fs::fstatvfs(&guarded).unwrap();
    assert_ne!(uid, 0);
    assert_eq!(fs::fstatfs(&guarded).unwrap().f_type as u64, TMPFS_MAGIC);
    assert!((1..=128 * 1024 * 1024).contains(&(space.f_blocks * space.f_frsize)));
    let state = root.join(format!("publisher-recovery-{}", random_id().unwrap()));
    private_dir(&state);

    let mut store = Store::open(&state).unwrap();
    let mut publisher = Publisher::open(&state).unwrap();
    let staged = |job: &str, request: &str, store: &mut Store| {
        let submission = Submission {
            request_id: request.into(),
            profile_id: "example".into(),
            stage_id: "33333333333333333333333333333333".into(),
            argv: vec!["empty".into()],
            wall_ms: 1000,
        };
        let mut record = JobRecord::intent(
            store.instance_id().into(),
            job.into(),
            &submission,
            "a".repeat(64),
            "a".repeat(64),
            "a".repeat(64),
            "b".repeat(64),
            "2026-01-01T00:00:00Z".into(),
        )
        .unwrap();
        store.write(&record).unwrap();
        for (state, launch) in [
            ("STARTING", "CGROUP_CREATED"),
            ("CLEANUP_PENDING", "EXEC_RELEASED"),
            ("EXPORTING", "CLEANED"),
        ] {
            record.sequence += 1;
            record.state = state.into();
            record.launch_stage = launch.into();
            record.cleanup_confirmed = state == "EXPORTING";
            if record.cleanup_confirmed {
                record.observed_exit = Some(ObservedExit {
                    exit_code: Some(0),
                    signal: None,
                });
            }
            store.write(&record).unwrap();
        }
        record
    };
    let mut prior = staged(BASELINE, "11111111111111111111111111111111", &mut store);
    let committed = publisher
        .commit(BASELINE, test_metadata(BASELINE), None, b"prior", b"")
        .unwrap();
    prior.sequence += 1;
    prior.state = "SUCCEEDED".into();
    prior.result_digest = Some(committed.result_digest.clone());
    store.write(&prior).unwrap();

    let uncertain = staged(CANDIDATE, "22222222222222222222222222222222", &mut store);
    publisher.fail_at = Some("result parent fsync");
    let error = publisher
        .commit(
            CANDIDATE,
            test_metadata(CANDIDATE),
            None,
            b"uncommitted",
            b"",
        )
        .err()
        .expect("missing post-rename error");
    assert!(
        matches!(error, Error::Publication(detail) if detail.kind == PublicationKind::IoUncertain
        && detail.io_error().and_then(io::Error::raw_os_error) == Some(libc::EIO))
    );
    let renamed = state.join("results").join(CANDIDATE);
    assert_eq!(
        std::fs::read(renamed.join("stdout.bin")).unwrap(),
        b"uncommitted"
    );
    assert!(store.records().unwrap().contains(&uncertain));
    assert_eq!(uncertain.state, "EXPORTING");
    assert!(uncertain.result_digest.is_none());
    drop(publisher);
    drop(store);

    let jobs = env_path("HEARTHRUN_JOBS");
    let empty_jobs = || {
        !std::fs::read_dir(&jobs)
            .unwrap()
            .any(|entry| entry.unwrap().file_type().unwrap().is_dir())
    };
    assert!(
        empty_jobs(),
        "restart verification requires an empty delegation"
    );
    let mut scheduler = Scheduler::open(Config {
        state: state.clone(),
        root: Some(jobs.clone()),
        launcher: env_path("HEARTHRUN_FAULT_LAUNCHER"),
        doctor: env_path("HEARTHRUN_FAULT_DOCTOR"),
    })
    .unwrap();
    assert_eq!(scheduler.doctor["compatible"], true);
    let Reply::Success(interrupted) = scheduler
        .request(Request::Result(CANDIDATE.into()))
        .resolve()
    else {
        panic!("restart did not publish its own interrupted result");
    };
    assert_eq!(interrupted["metadata"]["status"], "INTERRUPTED");
    assert!(interrupted["metadata"]["artifacts"]
        .as_array()
        .unwrap()
        .is_empty());
    assert!(std::fs::read(renamed.join("stdout.bin"))
        .unwrap()
        .is_empty());
    let Reply::Success(original) = scheduler
        .request(Request::Result(BASELINE.into()))
        .resolve()
    else {
        panic!("restart lost the prior verified result");
    };
    assert_eq!(original["result_digest"], committed.result_digest);
    assert!(empty_jobs());
    drop(scheduler);
    let store = Store::open(&state).unwrap();
    let recovered = store
        .records()
        .unwrap()
        .into_iter()
        .find(|record| record.job_id == CANDIDATE)
        .unwrap();
    assert_eq!(recovered.state, "INTERRUPTED");
    assert_eq!(
        recovered.cancel_reason.as_deref(),
        Some("SUPERVISOR_RESTART")
    );
    assert_eq!(
        recovered.result_digest.as_deref(),
        interrupted["result_digest"].as_str()
    );
    println!("synthetic_checkpoint=post_rename errno=EIO receipt_before_restart=false recovered=INTERRUPTED prior_result_readable=true owned_cgroups=0");
}
// The hook only exists in the existing verification-only test module. Each
// attempt observes the owned descriptors immediately before the unchanged
// startup fsync calls; modeled EIO is not a kernel/filesystem EIO experiment.
type StartupSyncCall = (&'static str, (u64, u64));

#[derive(Default)]
struct StartupSyncProbeState {
    fail_at: Option<&'static str>,
    calls: Vec<StartupSyncCall>,
}

thread_local! {
    static STARTUP_SYNC_PROBE: std::cell::RefCell<Option<StartupSyncProbeState>> =
        const { std::cell::RefCell::new(None) };
}

pub(super) fn before_startup_directory_sync(
    directory: &OwnedFd,
    site: &'static str,
) -> io::Result<()> {
    STARTUP_SYNC_PROBE.with(|probe| {
        let mut probe = probe.borrow_mut();
        let Some(probe) = probe.as_mut() else {
            return Ok(());
        };
        let stat = fs::fstat(directory)?;
        probe.calls.push((site, (stat.st_dev, stat.st_ino)));
        if probe.fail_at == Some(site) {
            probe.fail_at = None;
            return Err(io::Error::from_raw_os_error(libc::EIO));
        }
        Ok(())
    })
}

struct StartupSyncProbe;

impl StartupSyncProbe {
    fn arm(fail_at: Option<&'static str>) -> Self {
        STARTUP_SYNC_PROBE.with(|probe| {
            assert!(probe
                .borrow_mut()
                .replace(StartupSyncProbeState {
                    fail_at,
                    calls: Vec::new(),
                })
                .is_none());
        });
        Self
    }

    fn observations(&self) -> (bool, Vec<StartupSyncCall>) {
        STARTUP_SYNC_PROBE.with(|probe| {
            let probe = probe.borrow();
            let probe = probe.as_ref().unwrap();
            (probe.fail_at.is_some(), probe.calls.clone())
        })
    }
}

impl Drop for StartupSyncProbe {
    fn drop(&mut self) {
        STARTUP_SYNC_PROBE.with(|probe| *probe.borrow_mut() = None);
    }
}

fn startup_names(path: &Path) -> Vec<String> {
    let mut names: Vec<_> = std::fs::read_dir(path)
        .unwrap()
        .map(|entry| entry.unwrap().file_name().into_string().unwrap())
        .collect();
    assert!(names.len() <= 8, "unexpected startup test inventory growth");
    names.sort();
    names
}

#[derive(Debug, Eq, PartialEq)]
struct StartupBundleSnapshot {
    results_names: Vec<String>,
    bundle_names: Vec<String>,
    artifact_names: Vec<String>,
    bytes: [Vec<u8>; 3],
}

fn startup_bundle_snapshot(state: &Path) -> StartupBundleSnapshot {
    let results = state.join(RESULTS);
    let bundle = results.join(BASELINE);
    let snapshot = StartupBundleSnapshot {
        results_names: startup_names(&results),
        bundle_names: startup_names(&bundle),
        artifact_names: startup_names(&bundle.join(ARTIFACTS)),
        bytes: [METADATA, STDOUT, STDERR].map(|name| {
            let path = bundle.join(name);
            let info = path.symlink_metadata().unwrap();
            assert!(info.is_file() && info.len() <= MAX_HEADER_BYTES as u64);
            std::fs::read(path).unwrap()
        }),
    };
    assert_eq!(snapshot.results_names, vec![BASELINE]);
    assert_eq!(
        snapshot.bundle_names,
        vec![ARTIFACTS, METADATA, STDERR, STDOUT]
    );
    assert!(snapshot.artifact_names.is_empty());
    snapshot
}

fn assert_startup_bundle(publisher: &Publisher, prior: &CommittedResult) {
    let verified = publisher
        .read_result(BASELINE, &prior.result_digest)
        .unwrap();
    assert_eq!(verified.result_digest, prior.result_digest);
    assert_eq!(verified.metadata, prior.metadata);
    assert_eq!(verified.artifacts, prior.artifacts);
    assert!(verified.artifacts.is_empty());
    assert_eq!((verified.stdout_size, verified.stderr_size), (29, 34));
    assert_eq!(verified.stdout_sha256, prior.stdout_sha256);
    assert_eq!(verified.stderr_sha256, prior.stderr_sha256);
    assert_eq!(
        publisher
            .read_stream(BASELINE, &prior.result_digest, Stream::Stdout)
            .unwrap(),
        b"prior verified startup bytes\n"
    );
    assert_eq!(
        publisher
            .read_stream(BASELINE, &prior.result_digest, Stream::Stderr)
            .unwrap(),
        b"prior verified startup diagnostic\n"
    );
    assert!(!publisher.is_frozen());
}

// Catch a reopen that returns a Publisher despite failure of either required
// startup sync, misorders the owned descriptors, or changes the prior bundle.
fn observe_existing_publisher_startup(fail_at: Option<&'static str>) {
    let root = PathBuf::from(
        std::env::var_os("HEARTHRUN_ARTIFACT_TEST_ROOT")
            .expect("set HEARTHRUN_ARTIFACT_TEST_ROOT to a dedicated capped tmpfs"),
    );
    assert!(root.is_absolute() && root.canonicalize().unwrap() == root);
    let uid = rustix::process::geteuid().as_raw();
    let mount = open_root(&root, uid).unwrap();
    let space = fs::fstatvfs(&mount).unwrap();
    assert_ne!(uid, 0);
    assert_eq!(fs::fstatfs(&mount).unwrap().f_type as u64, TMPFS_MAGIC);
    assert!((1..=128 * 1024 * 1024).contains(&(space.f_blocks * space.f_frsize)));

    let state = root.join(format!("publisher-startup-{}", random_id().unwrap()));
    private_dir(&state);
    // Hold the real Store lock for every Publisher's full lifetime, including
    // failed and subsequent successful reopen attempts. No guest is launched.
    let _store = Store::open(&state).unwrap();
    let publisher = Publisher::open(&state).unwrap();
    let prior = publisher
        .commit(
            BASELINE,
            test_metadata(BASELINE),
            None,
            b"prior verified startup bytes\n",
            b"prior verified startup diagnostic\n",
        )
        .unwrap();
    assert_startup_bundle(&publisher, &prior);
    let snapshot = startup_bundle_snapshot(&state);
    drop(publisher);

    let identity = |path: &Path| {
        let stat = fs::stat(path).unwrap();
        (stat.st_dev, stat.st_ino)
    };
    let expected_calls = [
        ("results directory", identity(&state.join(RESULTS))),
        ("results parent", identity(&state)),
    ];
    assert_ne!(expected_calls[0].1, expected_calls[1].1);
    let probe = StartupSyncProbe::arm(fail_at);
    let outcome = Publisher::open(&state);
    let (pending, calls) = probe.observations();
    drop(probe);
    assert!(
        !pending,
        "actual Publisher startup sync injection was not reached"
    );
    let reached = if fail_at == Some("results directory") {
        1
    } else {
        2
    };
    assert_eq!(calls, expected_calls[..reached]);
    match fail_at {
        Some(site) => {
            let Err(Error::Publication(error)) = outcome else {
                panic!("failed {site} sync returned a Publisher/open receipt");
            };
            assert_eq!(error.kind, PublicationKind::IoUncertain);
            assert_eq!(
                error.message,
                match site {
                    "results directory" => "cannot sync results directory",
                    "results parent" => "cannot sync results parent",
                    _ => panic!("unknown startup test site"),
                }
            );
            assert_eq!(
                error.io_error().and_then(io::Error::raw_os_error),
                Some(libc::EIO)
            );
        }
        None => {
            let reopened = outcome.unwrap();
            assert_startup_bundle(&reopened, &prior);
            drop(reopened);
        }
    }
    assert_eq!(startup_bundle_snapshot(&state), snapshot);

    // Clearing the scoped injection restores both real startup fsync calls;
    // the same digest still verifies the exact prior bytes and empty artifacts.
    let probe = StartupSyncProbe::arm(None);
    let reopened = Publisher::open(&state).unwrap();
    let (pending, calls) = probe.observations();
    drop(probe);
    assert!(!pending);
    assert_eq!(calls, expected_calls);
    assert_startup_bundle(&reopened, &prior);
    assert_eq!(startup_bundle_snapshot(&state), snapshot);
    println!("publisher_startup_fault={fail_at:?} modeled_errno={} open_receipt={} prior_bundle=byte_identical prior_digest={} later_reopen=verified existing_results=true store_lock=held",
        if fail_at.is_some() { "EIO" } else { "none" }, fail_at.is_none(), prior.result_digest);
}

#[test]
fn existing_results_reopen_syncs_both_owned_directories_and_preserves_prior_bundle() {
    observe_existing_publisher_startup(None);
}

#[test]
fn existing_results_directory_sync_eio_withholds_publisher_and_preserves_prior_bundle() {
    observe_existing_publisher_startup(Some("results directory"));
}

#[test]
fn existing_results_parent_sync_eio_withholds_publisher_and_preserves_prior_bundle() {
    observe_existing_publisher_startup(Some("results parent"));
}
// Fresh Publisher startup must not acknowledge either failed directory sync.
// Only the two existing startup pre-syscall probes model EIO; successful paths
// continue through the real fsyncs. No guest, bundle or terminal record exists.
fn fresh_startup_store_bytes(state: &Path, instance: &str) -> [Vec<u8>; 3] {
    assert_eq!(startup_names(&state.join("records")), vec!["catalog.json"]);
    let bytes = ["instance.json", "supervisor.lock", "records/catalog.json"].map(|name| {
        let path = state.join(name);
        let stat = path.symlink_metadata().unwrap();
        assert!(stat.is_file() && stat.len() <= MAX_HEADER_BYTES as u64);
        std::fs::read(path).unwrap()
    });
    assert_eq!(
        serde_json::from_slice::<Value>(&bytes[0]).unwrap(),
        json!({"v": 1, "instance_id": instance})
    );
    assert!(bytes[1].is_empty());
    assert_eq!(
        serde_json::from_slice::<Value>(&bytes[2]).unwrap(),
        json!({"v": 1, "instance_id": instance, "entries": []})
    );
    bytes
}

fn observe_fresh_publisher_startup(fail_at: Option<&'static str>) {
    let root = PathBuf::from(
        std::env::var_os("HEARTHRUN_ARTIFACT_TEST_ROOT")
            .expect("set HEARTHRUN_ARTIFACT_TEST_ROOT to a dedicated capped tmpfs"),
    );
    assert!(root.is_absolute() && root.canonicalize().unwrap() == root);
    let uid = rustix::process::geteuid().as_raw();
    let mount = open_root(&root, uid).unwrap();
    let space = fs::fstatvfs(&mount).unwrap();
    assert_ne!(uid, 0);
    assert_eq!(fs::fstatfs(&mount).unwrap().f_type as u64, TMPFS_MAGIC);
    assert!((1..=128 * 1024 * 1024).contains(&(space.f_blocks * space.f_frsize)));

    let state = root.join(format!("publisher-fresh-startup-{}", random_id().unwrap()));
    private_dir(&state);
    // Store's real exclusive lock remains held across every Publisher lifetime.
    let store = Store::open(&state).unwrap();
    assert!(store.records().unwrap().is_empty());
    assert_eq!(
        startup_names(&state),
        vec!["instance.json", "records", "supervisor.lock"]
    );
    let persisted = fresh_startup_store_bytes(&state, store.instance_id());
    assert_eq!(
        state.join(RESULTS).symlink_metadata().unwrap_err().kind(),
        io::ErrorKind::NotFound
    );

    let probe = StartupSyncProbe::arm(fail_at);
    let outcome = Publisher::open(&state);
    let (pending, calls) = probe.observations();
    drop(probe);
    assert!(
        !pending,
        "fresh Publisher startup injection was not reached"
    );
    // The failed sync may leave the newly created directory visible. Visibility
    // is not a successful open or a durable result receipt. Preserve it intact.
    assert_eq!(
        startup_names(&state),
        vec!["instance.json", "records", "results", "supervisor.lock"]
    );
    assert!(startup_names(&state.join(RESULTS)).is_empty());
    let identity = |path: &Path| {
        let stat = fs::stat(path).unwrap();
        (stat.st_dev, stat.st_ino)
    };
    let expected_calls = [
        ("results directory", identity(&state.join(RESULTS))),
        ("results parent", identity(&state)),
    ];
    assert_ne!(expected_calls[0].1, expected_calls[1].1);
    assert_eq!(
        calls,
        expected_calls[..if fail_at == Some("results directory") {
            1
        } else {
            2
        }]
    );
    match fail_at {
        Some(site) => {
            let Err(Error::Publication(error)) = outcome else {
                panic!("fresh failed {site} sync returned a Publisher/open acknowledgement");
            };
            assert_eq!(error.kind, PublicationKind::IoUncertain);
            assert_eq!(
                error.message,
                match site {
                    "results directory" => "cannot sync results directory",
                    "results parent" => "cannot sync results parent",
                    _ => panic!("unknown fresh startup site"),
                }
            );
            assert_eq!(
                error.io_error().and_then(io::Error::raw_os_error),
                Some(libc::EIO)
            );
        }
        None => {
            let opened = outcome.unwrap();
            assert!(!opened.is_frozen());
            let stat = fs::fstat(opened.result_parent().unwrap()).unwrap();
            assert_eq!((stat.st_dev, stat.st_ino), expected_calls[0].1);
            drop(opened);
        }
    }
    assert_eq!(
        fresh_startup_store_bytes(&state, store.instance_id()),
        persisted
    );
    assert!(store.records().unwrap().is_empty());

    let probe = StartupSyncProbe::arm(None);
    let reopened = Publisher::open(&state).unwrap();
    let (pending, calls) = probe.observations();
    drop(probe);
    assert!(!pending);
    assert_eq!(calls, expected_calls);
    assert!(!reopened.is_frozen());
    let stat = fs::fstat(reopened.result_parent().unwrap()).unwrap();
    assert_eq!((stat.st_dev, stat.st_ino), expected_calls[0].1);
    assert_eq!(
        startup_names(&state),
        vec!["instance.json", "records", "results", "supervisor.lock"]
    );
    assert!(startup_names(&state.join(RESULTS)).is_empty());
    assert_eq!(
        fresh_startup_store_bytes(&state, store.instance_id()),
        persisted
    );
    assert!(store.records().unwrap().is_empty());
    println!("fresh_publisher_startup_fault={fail_at:?} modeled_errno={} open_acknowledgement={} result_receipt=false results_empty=true store_bytes=identical later_reopen=ordered_same_directory store_lock=held",
        if fail_at.is_some() { "EIO" } else { "none" }, fail_at.is_none());
}

#[test]
fn fresh_results_creation_syncs_both_owned_directories_without_a_result_receipt() {
    observe_fresh_publisher_startup(None);
}

#[test]
fn fresh_results_directory_sync_eio_withholds_publisher_and_preserves_empty_state() {
    observe_fresh_publisher_startup(Some("results directory"));
}

#[test]
fn fresh_results_parent_sync_eio_withholds_publisher_and_preserves_empty_state() {
    observe_fresh_publisher_startup(Some("results parent"));
}

thread_local! {
    static FAIL_RESULTS_DIR_CREATE: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

pub(super) fn before_results_dir_create(_root: &OwnedFd) -> io::Result<()> {
    if FAIL_RESULTS_DIR_CREATE.with(|flag| flag.replace(false)) {
        Err(io::Error::from_raw_os_error(libc::EIO))
    } else {
        Ok(())
    }
}

#[test]
fn fresh_results_dir_create_eio_withholds_publisher_and_allows_retry() {
    let root = PathBuf::from(
        std::env::var_os("HEARTHRUN_ARTIFACT_TEST_ROOT")
            .expect("set HEARTHRUN_ARTIFACT_TEST_ROOT to a dedicated capped tmpfs"),
    );
    assert!(root.is_absolute() && root.canonicalize().unwrap() == root);
    let uid = rustix::process::geteuid().as_raw();
    let mount = open_root(&root, uid).unwrap();
    let space = fs::fstatvfs(&mount).unwrap();
    assert_ne!(uid, 0);
    assert_eq!(fs::fstatfs(&mount).unwrap().f_type as u64, TMPFS_MAGIC);
    assert!((1..=128 * 1024 * 1024).contains(&(space.f_blocks * space.f_frsize)));

    let state = root.join(format!("publisher-create-eio-{}", random_id().unwrap()));
    private_dir(&state);
    let store = Store::open(&state).unwrap();
    let persisted = fresh_startup_store_bytes(&state, store.instance_id());
    FAIL_RESULTS_DIR_CREATE.with(|flag| flag.set(true));
    let outcome = Publisher::open(&state);
    assert!(!FAIL_RESULTS_DIR_CREATE.with(|flag| flag.replace(false)));
    let Err(Error::Publication(error)) = outcome else {
        panic!("modeled results-dir-create EIO returned Publisher");
    };
    assert_eq!(error.kind, PublicationKind::IoUncertain);
    assert_eq!(error.message, "cannot create results directory");
    assert_eq!(
        error.io_error().and_then(io::Error::raw_os_error),
        Some(libc::EIO)
    );
    assert_eq!(
        state.join(RESULTS).symlink_metadata().unwrap_err().kind(),
        io::ErrorKind::NotFound
    );
    assert_eq!(
        fresh_startup_store_bytes(&state, store.instance_id()),
        persisted
    );

    let publisher = Publisher::open(&state).unwrap();
    let committed = publisher
        .commit(BASELINE, test_metadata(BASELINE), None, b"after-retry", b"")
        .unwrap();
    assert_eq!(
        publisher
            .read_stream(BASELINE, &committed.result_digest, Stream::Stdout)
            .unwrap(),
        b"after-retry"
    );
    println!("create_boundary fault=publisher_results_dir_create modeled_errno=EIO results_absent=true store_bytes=identical retry_commit=verified");
}
