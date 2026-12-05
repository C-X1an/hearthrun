//! Benign ordinary-I/O models around real owner-only Retention/Store/Publisher I/O.
//! No guest, process launch, IPC listener, crash simulation or containment claim.
use super::*;
use crate::artifacts::Stream;
use crate::staging::write_new;
use crate::store::{ObservedExit, Store};
use hearthrun_domain::protocol::Submission;
use serde_json::json;
use std::cell::RefCell;
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};

const TARGET: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
const PRIOR: &str = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
const NEXT: &str = "cccccccccccccccccccccccccccccccc";
const PRESSURE: usize = 30;

#[derive(Default)]
struct Fault {
    fail: Option<&'static str>,
    consumed: bool,
    trace: Vec<&'static str>,
}
thread_local! {
    static FAULT: RefCell<Fault> = RefCell::new(Fault::default());
}
struct Guard;
impl Guard {
    fn arm(site: Option<&'static str>) -> Self {
        FAULT.with(|slot| {
            *slot.borrow_mut() = Fault {
                fail: site,
                ..Fault::default()
            }
        });
        Self
    }
    fn trace(&self) -> Vec<&'static str> {
        FAULT.with(|slot| slot.borrow().trace.clone())
    }
    fn consumed(&self) -> bool {
        FAULT.with(|slot| slot.borrow().consumed)
    }
}
impl Drop for Guard {
    fn drop(&mut self) {
        FAULT.with(|slot| *slot.borrow_mut() = Fault::default());
    }
}
pub(super) fn before(site: &'static str) -> io::Result<()> {
    FAULT.with(|slot| {
        let mut fault = slot.borrow_mut();
        fault.trace.push(site);
        if fault.fail == Some(site) && !fault.consumed {
            fault.consumed = true;
            Err(io::Error::from_raw_os_error(libc::EIO))
        } else {
            Ok(())
        }
    })
}
pub(super) fn before_marker_write(file: &mut File, bytes: &[u8]) -> io::Result<()> {
    let partial = FAULT.with(|slot| slot.borrow().fail == Some("marker partial write"));
    if partial {
        // Model a real successful prefix followed by ordinary EIO; no fsync is bypassed.
        use std::io::Write;
        file.write_all(&bytes[..16])?;
        before("marker partial write")?;
    }
    before("marker write")
}

fn private(path: &Path) {
    std::fs::DirBuilder::new().mode(0o700).create(path).unwrap();
}
fn case(label: &str) -> PathBuf {
    let root = PathBuf::from(
        std::env::var_os("HEARTHRUN_ARTIFACT_TEST_ROOT")
            .expect("set HEARTHRUN_ARTIFACT_TEST_ROOT to a dedicated capped tmpfs"),
    );
    assert!(root.is_absolute() && root.canonicalize().unwrap() == root);
    let guarded = crate::staging::private_dir(&root).unwrap();
    let uid = rustix::process::geteuid().as_raw();
    let space = fs::fstatvfs(&guarded).unwrap();
    assert_ne!(uid, 0);
    assert_eq!(fs::fstatfs(&guarded).unwrap().f_type as u64, 0x0102_1994);
    assert!((1..=128 * 1024 * 1024).contains(&(space.f_blocks * space.f_frsize)));
    let path = root.join(format!(
        "retention-{label}-{}",
        hearthrun_launcher::image::lower_hex(&crate::lifecycle::nonce().unwrap())
    ));
    private(&path);
    path
}
type Snapshot = BTreeMap<PathBuf, (u32, u64, Vec<u8>)>;
fn snapshot(root: &Path) -> Snapshot {
    fn visit(root: &Path, path: &Path, map: &mut Snapshot) {
        let meta = std::fs::symlink_metadata(path).unwrap();
        assert!(meta.is_dir() || meta.is_file());
        let bytes = if meta.is_file() {
            std::fs::read(path).unwrap()
        } else {
            Vec::new()
        };
        map.insert(
            path.strip_prefix(root).unwrap().into(),
            (meta.mode(), meta.uid() as u64, bytes),
        );
        if meta.is_dir() {
            for entry in std::fs::read_dir(path).unwrap() {
                visit(root, &entry.unwrap().path(), map);
            }
        }
    }
    let mut map = BTreeMap::new();
    visit(root, root, &mut map);
    map
}
fn committed(
    store: &mut Store,
    publisher: &Publisher,
    id: &str,
    large: bool,
) -> (JobRecord, CommittedResult) {
    let submission = Submission {
        request_id: id.into(),
        profile_id: "example".into(),
        stage_id: "33333333333333333333333333333333".into(),
        argv: vec!["empty".into()],
        wall_ms: 1000,
    };
    let mut record = JobRecord::intent(
        store.instance_id().into(),
        id.into(),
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
    let output = large.then(|| {
        // A bounded real 3 MiB artifact, rather than fabricated accounting, makes
        // thirty ordinary reservations exceed the byte budget by this one result.
        let output = case("artifact-source");
        let mut file = std::fs::OpenOptions::new()
            .create_new(true)
            .write(true)
            .mode(0o600)
            .open(output.join("payload.bin"))
            .unwrap();
        use std::io::Write;
        file.write_all(&vec![b'x'; 3 * 1024 * 1024]).unwrap();
        file.sync_all().unwrap();
        fs::open(
            &output,
            OFlags::PATH | OFlags::DIRECTORY | OFlags::CLOEXEC | OFlags::NOFOLLOW,
            Mode::empty(),
        )
        .unwrap()
    });
    let metadata = json!({"v":1,"job_id":id,"status":"SUCCEEDED","cleanup_confirmed":true,
        "policy_sha256":"b".repeat(64),"environment_id":"retention-owned-marker-io-model",
        "exit_code":0,"signal":null,"stdout_truncated":false,"stderr_truncated":false,"artifacts":[]});
    let result = publisher
        .commit(id, metadata, output, b"committed bytes", b"")
        .unwrap();
    record.sequence += 1;
    record.state = "SUCCEEDED".into();
    record.result_digest = Some(result.result_digest.clone());
    store.write(&record).unwrap();
    (record, result)
}
struct Fixture {
    state: PathBuf,
    store: Store,
    publisher: Publisher,
    retention: Retention,
    records: BTreeMap<String, JobRecord>,
    target: CommittedResult,
    prior: CommittedResult,
}
impl Fixture {
    fn new(label: &str, large: bool) -> Self {
        let state = case(label);
        let mut store = Store::open(&state).unwrap();
        let publisher = Publisher::open(&state).unwrap();
        let mut retention = Retention::open(&state).unwrap();
        let (target_record, target) = committed(&mut store, &publisher, TARGET, large);
        retention.remember(&target).unwrap();
        let (prior_record, prior) = committed(&mut store, &publisher, PRIOR, false);
        retention.remember(&prior).unwrap();
        let records = [(TARGET.into(), target_record), (PRIOR.into(), prior_record)]
            .into_iter()
            .collect();
        Self {
            state,
            store,
            publisher,
            retention,
            records,
            target,
            prior,
        }
    }
    fn visible_marker(&self) {
        write_new(
            &self.state.join("evicted").join(TARGET),
            self.target.result_digest.as_bytes(),
        )
        .unwrap();
    }
    fn prior_readable(&self) {
        assert!(!self
            .retention
            .evicted(PRIOR, &self.prior.result_digest)
            .unwrap());
        let _pin = self.retention.pin(PRIOR).unwrap();
        assert_eq!(
            self.publisher
                .read_stream(PRIOR, &self.prior.result_digest, Stream::Stdout)
                .unwrap(),
            b"committed bytes"
        );
    }
    fn next_accepted(&mut self) {
        let (record, result) = committed(&mut self.store, &self.publisher, NEXT, false);
        self.retention.remember(&result).unwrap();
        self.records.insert(NEXT.into(), record);
        assert!(!self.retention.evicted(NEXT, &result.result_digest).unwrap());
        let _pin = self.retention.pin(NEXT).unwrap();
    }
}
fn exact_eio(error: io::Error, guard: &Guard) {
    assert_eq!(error.raw_os_error(), Some(libc::EIO));
    assert!(
        guard.consumed(),
        "armed real Retention I/O boundary was not reached"
    );
}

// Break caught: treating visible digest bytes as acknowledged eviction.
#[test]
fn visible_unconfirmed_marker_preserves_the_live_result_read_path() {
    let fixture = Fixture::new("visible", false);
    fixture.visible_marker();
    let guard = Guard::arm(None);
    assert!(
        !fixture
            .retention
            .evicted(TARGET, &fixture.target.result_digest)
            .unwrap(),
        "visible marker bytes were acknowledged without persistence confirmation"
    );
    let _pin = fixture.retention.pin(TARGET).unwrap();
    assert_eq!(
        fixture
            .publisher
            .read_stream(TARGET, &fixture.target.result_digest, Stream::Stdout)
            .unwrap(),
        b"committed bytes"
    );
    assert!(
        guard.trace().is_empty(),
        "result read introduced retention persistence I/O"
    );
    fixture.prior_readable();
    println!(
        "retention_visible_marker confirmed=false prior_result_readable=true fsync_on_read=false"
    );
}

// Break caught: reusing confirmation for another inode with the same digest.
#[test]
fn replacement_marker_requires_its_own_confirmation() {
    let mut fixture = Fixture::new("identity", false);
    fixture.visible_marker();
    fixture
        .retention
        .reconcile(&fixture.publisher, &fixture.records)
        .unwrap();
    let marker = fixture.state.join("evicted").join(TARGET);
    let before = std::fs::metadata(&marker).unwrap();
    let replacement = fixture.state.join("evicted").join(NEXT);
    write_new(&replacement, fixture.target.result_digest.as_bytes()).unwrap();
    let after = std::fs::metadata(&replacement).unwrap();
    assert_ne!((before.dev(), before.ino()), (after.dev(), after.ino()));
    std::fs::rename(&replacement, &marker).unwrap();
    let guard = Guard::arm(None);
    assert!(!fixture
        .retention
        .evicted(TARGET, &fixture.target.result_digest)
        .unwrap());
    assert!(guard.trace().is_empty());
    drop(guard);
    let before_retry = snapshot(&fixture.state);
    let guard = Guard::arm(Some("marker file fsync"));
    exact_eio(
        fixture
            .retention
            .reconcile(&fixture.publisher, &fixture.records)
            .unwrap_err(),
        &guard,
    );
    assert_eq!(snapshot(&fixture.state), before_retry);
    assert!(!fixture
        .retention
        .evicted(TARGET, &fixture.target.result_digest)
        .unwrap());
    drop(guard);
    fixture
        .retention
        .reconcile(&fixture.publisher, &fixture.records)
        .unwrap();
    assert!(fixture
        .retention
        .evicted(TARGET, &fixture.target.result_digest)
        .unwrap());
    fixture.prior_readable();
    println!("retention_marker_identity replacement_confirmation_reused=false pre_resync_unchanged=true prior_readable=true");
}

// Break caught: accepting an existing/fresh directory without both startup syncs.
#[test]
fn fresh_and_existing_marker_directory_open_sync_errors_refuse() {
    for existing in [false, true] {
        for site in ["marker directory open fsync", "state root open fsync"] {
            let state = case("open");
            let _store = Store::open(&state).unwrap();
            if existing {
                Retention::open(&state).unwrap();
            }
            let guard = Guard::arm(Some(site));
            let error = Retention::open(&state)
                .err()
                .expect("startup acknowledged an unconfirmed marker directory");
            exact_eio(error, &guard);
            let trace = guard.trace();
            let expected = if site == "marker directory open fsync" {
                vec!["evicted directory create", site]
            } else {
                vec![
                    "evicted directory create",
                    "marker directory open fsync",
                    site,
                ]
            };
            assert_eq!(trace, expected);
            assert!(state.join("evicted").is_dir());
            assert_eq!(std::fs::read_dir(state.join("evicted")).unwrap().count(), 0);
            drop(guard);
            Retention::open(&state).unwrap();
            println!("retention_open existing={existing} fault={site:?} returned_eio=true opened_owner=false retry_confirmed=true");
        }
    }
}

// Break caught: reconciliation deletes/skips accounting before marker resync.
#[test]
fn existing_marker_reconcile_errors_preserve_committed_bundles() {
    for site in ["marker file fsync", "marker directory fsync"] {
        let mut fixture = Fixture::new("reconcile", false);
        fixture.visible_marker();
        fixture.retention = Retention::open(&fixture.state).unwrap();
        let before = snapshot(&fixture.state);
        let guard = Guard::arm(Some(site));
        let error = fixture
            .retention
            .reconcile(&fixture.publisher, &fixture.records)
            .expect_err("reconciliation accepted a marker without resync");
        exact_eio(error, &guard);
        assert_eq!(snapshot(&fixture.state), before);
        assert!(!fixture
            .retention
            .evicted(TARGET, &fixture.target.result_digest)
            .unwrap());
        assert!(
            fixture.retention.pin(PRIOR).is_err(),
            "accounting changed before all markers persisted"
        );
        assert!(fixture.retention.pin(TARGET).is_err());
        assert_eq!(
            guard.trace(),
            if site == "marker file fsync" {
                vec![site]
            } else {
                vec!["marker file fsync", site]
            }
        );
        drop(guard);
        fixture
            .retention
            .reconcile(&fixture.publisher, &fixture.records)
            .unwrap();
        assert!(fixture
            .retention
            .evicted(TARGET, &fixture.target.result_digest)
            .unwrap());
        assert!(!fixture.state.join("results").join(TARGET).exists());
        fixture.prior_readable();
        fixture.next_accepted();
        let guard = Guard::arm(None);
        fixture
            .retention
            .make_room(&fixture.publisher, &fixture.records, 1)
            .unwrap();
        fixture.prior_readable();
        assert!(
            guard.trace().is_empty(),
            "ordinary admission introduced marker fsyncs"
        );
        println!("retention_reconcile fault={site:?} pre_resync_snapshot_unchanged=true accounting_omission=false retry_confirmed=true prior_readable=true new_commit_accepted=true");
    }
}

// Break caught: a same-owner make_room retry accepts marker bytes after fsync EIO.
#[test]
fn marker_sync_errors_require_resync_before_same_process_eviction_retry() {
    for site in ["marker file fsync", "marker directory fsync"] {
        let mut fixture = Fixture::new("retry", true);
        let bundles = snapshot(&fixture.state.join("results"));
        let guard = Guard::arm(Some(site));
        let error = fixture
            .retention
            .make_room(&fixture.publisher, &fixture.records, PRESSURE)
            .expect_err("eviction ignored marker persistence error");
        exact_eio(error, &guard);
        assert_eq!(snapshot(&fixture.state.join("results")), bundles);
        assert_eq!(
            std::fs::read(fixture.state.join("evicted").join(TARGET)).unwrap(),
            fixture.target.result_digest.as_bytes()
        );
        assert!(!fixture
            .retention
            .evicted(TARGET, &fixture.target.result_digest)
            .unwrap());
        let pin = fixture.retention.pin(TARGET).unwrap();
        assert_eq!(
            fixture
                .publisher
                .read_stream(TARGET, &fixture.target.result_digest, Stream::Stdout)
                .unwrap(),
            b"committed bytes"
        );
        drop(pin);
        fixture.prior_readable();
        drop(guard);
        let before_retry = snapshot(&fixture.state);
        let guard = Guard::arm(Some(site));
        let error = fixture
            .retention
            .make_room(&fixture.publisher, &fixture.records, PRESSURE)
            .expect_err("same-process retry accepted visible marker without resync");
        exact_eio(error, &guard);
        assert_eq!(snapshot(&fixture.state), before_retry);
        assert!(!guard.trace().iter().any(|entry| entry.contains("unlink")));
        drop(guard);
        let guard = Guard::arm(None);
        fixture
            .retention
            .make_room(&fixture.publisher, &fixture.records, PRESSURE)
            .unwrap();
        let trace = guard.trace();
        assert_eq!(
            &trace[..2],
            &["marker file fsync", "marker directory fsync"]
        );
        assert!(fixture
            .retention
            .evicted(TARGET, &fixture.target.result_digest)
            .unwrap());
        assert!(!fixture.state.join("results").join(TARGET).exists());
        assert!(fixture.retention.pin(TARGET).is_err());
        fixture.prior_readable();
        fixture.next_accepted();
        println!("retention_live_retry fault={site:?} failed_retry_snapshot_unchanged=true resync_before_delete=true prior_readable=true new_commit_accepted=true");
    }
}

// Break caught: overwriting/adopting an empty or partial uncertain marker.
#[test]
fn marker_write_errors_preserve_partial_bytes_and_refuse_retry() {
    for (site, prefix_len) in [("marker write", 0), ("marker partial write", 16)] {
        let mut fixture = Fixture::new("write", true);
        let bundles = snapshot(&fixture.state.join("results"));
        let guard = Guard::arm(Some(site));
        let error = fixture
            .retention
            .make_room(&fixture.publisher, &fixture.records, PRESSURE)
            .unwrap_err();
        exact_eio(error, &guard);
        let marker = fixture.state.join("evicted").join(TARGET);
        assert_eq!(
            std::fs::read(&marker).unwrap(),
            &fixture.target.result_digest.as_bytes()[..prefix_len]
        );
        assert_eq!(snapshot(&fixture.state.join("results")), bundles);
        fixture.prior_readable();
        drop(guard);
        let before_retry = snapshot(&fixture.state);
        let guard = Guard::arm(None);
        assert_eq!(
            fixture
                .retention
                .make_room(&fixture.publisher, &fixture.records, PRESSURE)
                .unwrap_err()
                .kind(),
            io::ErrorKind::InvalidData
        );
        assert_eq!(
            fixture
                .retention
                .evicted(TARGET, &fixture.target.result_digest)
                .unwrap_err()
                .kind(),
            io::ErrorKind::InvalidData
        );
        assert_eq!(snapshot(&fixture.state), before_retry);
        assert!(
            guard.trace().is_empty(),
            "partial marker was rewritten or synchronized as valid"
        );
        drop(guard);
        let mut restarted = Retention::open(&fixture.state).unwrap();
        assert_eq!(
            restarted
                .reconcile(&fixture.publisher, &fixture.records)
                .unwrap_err()
                .kind(),
            io::ErrorKind::InvalidData
        );
        assert_eq!(snapshot(&fixture.state), before_retry);
        println!("retention_marker_write fault={site:?} prefix_bytes={prefix_len} partial_preserved=true retry_refused=true restart_refused=true prior_readable=true");
    }
}

// Break caught: recursive deletion starts without confirmed marker, or hides EIO.
#[test]
fn recursive_cleanup_errors_follow_marker_confirmation_and_preserve_prior_result() {
    for site in [
        "result file unlink",
        "result directory unlink",
        "result parent fsync",
    ] {
        let mut fixture = Fixture::new("cleanup", true);
        let prior = snapshot(&fixture.state.join("results").join(PRIOR));
        let guard = Guard::arm(Some(site));
        let error = fixture
            .retention
            .make_room(&fixture.publisher, &fixture.records, PRESSURE)
            .unwrap_err();
        exact_eio(error, &guard);
        assert_eq!(snapshot(&fixture.state.join("results").join(PRIOR)), prior);
        let trace = guard.trace();
        let marker_sync = trace
            .iter()
            .position(|&item| item == "marker directory fsync")
            .unwrap();
        let unlink = trace
            .iter()
            .position(|&item| item.contains("unlink"))
            .unwrap();
        assert!(marker_sync < unlink);
        assert!(fixture
            .retention
            .evicted(TARGET, &fixture.target.result_digest)
            .unwrap());
        fixture.prior_readable();
        drop(guard);
        let mut restarted = Retention::open(&fixture.state).unwrap();
        restarted
            .reconcile(&fixture.publisher, &fixture.records)
            .unwrap();
        assert!(restarted
            .evicted(TARGET, &fixture.target.result_digest)
            .unwrap());
        assert!(!fixture.state.join("results").join(TARGET).exists());
        assert!(restarted.pin(PRIOR).is_ok());
        println!("retention_cleanup fault={site:?} marker_confirmed_before_delete=true returned_eio=true prior_unchanged=true restart_reconciled=true");
    }
}

// Break caught: acknowledging eviction when exclusive marker creation failed.
// Only ordinary modeled I/O on owned fixtures; no kernel EIO or power-loss claim.
#[test]
fn marker_create_eio_preserves_results_accounting_and_allows_real_retry() {
    let mut fixture = Fixture::new("create", true);
    // Select the intended oldest result without depending on wall-clock order.
    fixture.retention.kept.get_mut(TARGET).unwrap().committed = std::time::UNIX_EPOCH;
    fixture.retention.kept.get_mut(PRIOR).unwrap().committed =
        std::time::UNIX_EPOCH + std::time::Duration::from_secs(1);
    assert_eq!(fixture.retention.kept.len(), 2);
    assert!(fixture.retention.confirmed.is_empty());
    let retained = fixture
        .retention
        .kept
        .values()
        .map(|entry| entry.bytes)
        .sum::<u64>();
    assert!(retained + PRESSURE as u64 * RESERVATION > MAX_BYTES);
    assert!(fixture.retention.kept[PRIOR].bytes + PRESSURE as u64 * RESERVATION <= MAX_BYTES);
    let accounting = |retention: &Retention| {
        retention
            .kept
            .iter()
            .map(|(id, entry)| {
                (
                    id.clone(),
                    (
                        entry.bytes,
                        entry.committed,
                        Arc::strong_count(&entry.readers),
                    ),
                )
            })
            .collect::<BTreeMap<_, _>>()
    };
    let before_accounting = accounting(&fixture.retention);
    let before_state = snapshot(&fixture.state);
    let before_records = snapshot(&fixture.state.join("records"));
    let before_prior = snapshot(&fixture.state.join("results").join(PRIOR));
    let marker = fixture.state.join("evicted").join(TARGET);
    assert_eq!(
        std::fs::symlink_metadata(&marker).unwrap_err().kind(),
        io::ErrorKind::NotFound
    );

    let guard = Guard::arm(Some("marker create"));
    let error = fixture
        .retention
        .make_room(&fixture.publisher, &fixture.records, PRESSURE)
        .expect_err("make_room acknowledged modeled marker-create EIO");
    exact_eio(error, &guard);
    assert_eq!(guard.trace(), vec!["marker create"]);
    assert_eq!(snapshot(&fixture.state), before_state);
    assert_eq!(accounting(&fixture.retention), before_accounting);
    assert!(fixture.retention.confirmed.is_empty());
    assert_eq!(
        std::fs::symlink_metadata(&marker).unwrap_err().kind(),
        io::ErrorKind::NotFound
    );
    assert!(!fixture
        .retention
        .evicted(TARGET, &fixture.target.result_digest)
        .unwrap());
    let pin = fixture.retention.pin(TARGET).unwrap();
    assert_eq!(
        fixture
            .publisher
            .read_result(TARGET, &fixture.target.result_digest)
            .unwrap()
            .result_digest,
        fixture.target.result_digest
    );
    assert_eq!(
        fixture
            .publisher
            .read_stream(TARGET, &fixture.target.result_digest, Stream::Stdout)
            .unwrap(),
        b"committed bytes"
    );
    drop(pin);
    fixture.prior_readable();
    assert!(!fixture.publisher.is_frozen());
    assert_eq!(accounting(&fixture.retention), before_accounting);
    drop(guard);

    // No marker exists after creation EIO. This retry must execute the real
    // exclusive create, complete marker write/file+directory sync, then cleanup.
    let guard = Guard::arm(None);
    fixture
        .retention
        .make_room(&fixture.publisher, &fixture.records, PRESSURE)
        .unwrap();
    let trace = guard.trace();
    assert_eq!(
        &trace[..4],
        &[
            "marker create",
            "marker write",
            "marker file fsync",
            "marker directory fsync"
        ]
    );
    let first_unlink = trace
        .iter()
        .position(|site| site.contains("unlink"))
        .unwrap();
    assert!(first_unlink >= 4);
    assert!(!guard.consumed());
    assert_eq!(
        std::fs::read(&marker).unwrap(),
        fixture.target.result_digest.as_bytes()
    );
    let marker_metadata = std::fs::symlink_metadata(&marker).unwrap();
    assert!(marker_metadata.is_file());
    assert_eq!(marker_metadata.uid(), rustix::process::geteuid().as_raw());
    assert_eq!(marker_metadata.mode() & 0o7777, 0o600);
    assert_eq!(marker_metadata.nlink(), 1);
    assert_eq!(marker_metadata.len(), 64);
    let names_in = |path: &Path| {
        let mut names = std::fs::read_dir(path)
            .unwrap()
            .map(|entry| entry.unwrap().file_name().into_string().unwrap())
            .collect::<Vec<_>>();
        names.sort();
        names
    };
    assert_eq!(names_in(&fixture.state.join("results")), vec![PRIOR]);
    assert_eq!(names_in(&fixture.state.join("evicted")), vec![TARGET]);
    assert!(fixture
        .retention
        .evicted(TARGET, &fixture.target.result_digest)
        .unwrap());
    assert!(fixture.retention.pin(TARGET).is_err());
    assert_eq!(fixture.retention.kept.len(), 1);
    assert!(fixture.retention.kept.contains_key(PRIOR));
    assert_eq!(fixture.retention.confirmed.len(), 1);
    assert!(fixture.retention.confirmed.contains_key(TARGET));
    assert_eq!(snapshot(&fixture.state.join("records")), before_records);
    assert_eq!(
        snapshot(&fixture.state.join("results").join(PRIOR)),
        before_prior
    );
    fixture.prior_readable();
    println!(
        "{}",
        json!({
            "case": "retention_marker_create",
            "fault_mode": "modeled_EIO_before_openat2",
            "returned_eio": true,
            "failed_call_acknowledged": false,
            "failed_call_state_unchanged": true,
            "failed_call_accounting_unchanged": true,
            "failed_call_marker_absent": true,
            "prior_result_readable": true,
            "retry_create_write_sync_cleanup": "real_owned_IO",
            "retry_evicted_only": TARGET,
            "journal_bytes_unchanged": true,
            "kernel_generated_eio": false,
            "physical_power_loss": "not_tested"
        })
    );
}

#[test]
fn evicted_dir_create_eio_refuses_open_and_allows_retry() {
    let state = case("evicted-create");
    let store = Store::open(&state).unwrap();
    let before_state = snapshot(&state);
    assert!(!state.join("evicted").exists());

    let guard = Guard::arm(Some("evicted directory create"));
    let error = Retention::open(&state)
        .err()
        .expect("modeled evicted-dir-create EIO returned Retention");
    exact_eio(error, &guard);
    assert_eq!(guard.trace(), vec!["evicted directory create"]);
    assert!(!state.join("evicted").exists());
    assert_eq!(snapshot(&state), before_state);
    drop(guard);

    let guard = Guard::arm(None);
    let _retention = Retention::open(&state).unwrap();
    assert_eq!(
        guard.trace(),
        vec![
            "evicted directory create",
            "marker directory open fsync",
            "state root open fsync"
        ]
    );
    assert!(state.join("evicted").is_dir());
    assert!(store.records().unwrap().is_empty());
    println!("create_boundary fault=retention_evicted_dir_create modeled_errno=EIO evicted_absent=true retry_open=verified");
}
