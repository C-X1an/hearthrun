//! Locked stream retention and event-ring observations.
use super::*;
use crate::output::StreamOutput;
use std::io::Cursor;

use crate::native_check;

const RETAINED_PER_STREAM: usize = 1_048_576;
const JOB: &str = "11111111111111111111111111111111";

#[test]
fn oversized_bytes_stop_at_each_stream_cap() {
    let bytes = vec![b'x'; RETAINED_PER_STREAM + 73_219];
    for _ in 0..2 {
        let mut source = Cursor::new(&bytes);
        let mut stream = StreamOutput::default();
        for _ in 0..32 {
            stream.drain(&mut source).unwrap();
            assert!(
                stream.bytes.len() <= RETAINED_PER_STREAM,
                "retained stream exceeded exactly 1 MiB"
            );
            if stream.eof {
                break;
            }
        }
        assert!(stream.eof && stream.truncated());
        assert_eq!(stream.bytes, bytes[..RETAINED_PER_STREAM]);
        assert_eq!(stream.discarded, 73_219);
    }
    println!("{{\"case\":\"stream_buffer_bound\",\"status\":\"PASS\",\"per_stream_bytes\":1048576,\"discarded_bytes_per_stream\":73219}}");
}

fn setting(name: &str) -> PathBuf {
    let path = PathBuf::from(std::env::var_os(name).unwrap_or_else(|| panic!("set {name}")));
    assert!(path.is_absolute());
    path
}

fn page(scheduler: &mut Scheduler, after_seq: u64) -> Value {
    match scheduler
        .request(Request::Events {
            job_id: JOB.into(),
            after_seq,
            limit: 100,
        })
        .resolve()
    {
        Reply::Success(data) => data,
        Reply::Error(error) => panic!("events page failed: {error:?}"),
    }
}

#[test]
fn real_stream_flood_and_finite_event_ring() {
    native_check::run(
        "tests/integration/resources.py",
        &["--streams-only"],
        &[
            ("--bin-dir", "HEARTHRUN_STREAM_TEST_BIN_DIR"),
            ("--doctor", "HEARTHRUN_STREAM_TEST_DOCTOR"),
            ("--fixture", "HEARTHRUN_STREAM_TEST_FIXTURE"),
            ("--cgroup-root", "HEARTHRUN_JOBS"),
            ("--work", "HEARTHRUN_STREAM_TEST_WORK"),
        ],
    );

    let jobs = setting("HEARTHRUN_JOBS");
    let uid = rustix::process::geteuid().as_raw();
    assert_ne!(uid, 0);
    assert_eq!(rustix::process::getuid().as_raw(), uid);
    assert!(rustix::process::getgroups().unwrap().is_empty());
    let root = JobsRoot::open(&jobs, uid).unwrap();
    assert!(root.list_job_names().unwrap().is_empty());
    let state = setting("HEARTHRUN_STREAM_TEST_RING");
    super::terminal::bounded_work(&state);
    let mut scheduler = Scheduler::open(Config {
        state,
        root: Some(jobs),
        launcher: setting("HEARTHRUN_STREAM_TEST_BIN_DIR").join("hearthrun-launcher"),
        doctor: setting("HEARTHRUN_STREAM_TEST_DOCTOR"),
    })
    .unwrap();
    assert_eq!(scheduler.doctor["compatible"], true);

    let submission = Submission {
        request_id: "2".repeat(32),
        profile_id: "example".into(),
        stage_id: "3".repeat(32),
        argv: vec!["empty".into()],
        wall_ms: 1000,
    };
    let mut record = JobRecord::intent(
        scheduler.store.instance_id().into(),
        JOB.into(),
        &submission,
        "a".repeat(64),
        "b".repeat(64),
        "c".repeat(64),
        "d".repeat(64),
        "2026-01-01T00:00:00Z".into(),
    )
    .unwrap();
    // The finite guest exercises real paging above. Generate synthetic events
    // in the same scheduler event path to test exact rollover beyond 1,024.
    for sequence in 1..=1027 {
        record.sequence = sequence;
        scheduler.emit(&record);
    }
    scheduler.records.insert(JOB.into(), record);
    let stale = page(&mut scheduler, 0);
    assert_eq!(stale["truncated"], true);
    assert_eq!(stale["events"][0]["sequence"], 4);
    assert_eq!(stale["next_seq"], 103);
    let mut observed = Vec::new();
    let mut after_seq = 3;
    for _ in 0..11 {
        let next = page(&mut scheduler, after_seq);
        let events = next["events"].as_array().unwrap();
        assert!((1..=100).contains(&events.len()));
        assert_eq!(next["truncated"], false);
        for event in events {
            assert_eq!(event["job_id"], JOB);
            observed.push(event["sequence"].as_u64().unwrap());
        }
        after_seq = next["next_seq"].as_u64().unwrap();
        assert_eq!(after_seq, *observed.last().unwrap());
    }
    assert_eq!(observed, (4..=1027).collect::<Vec<_>>());
    let end = page(&mut scheduler, 1027);
    assert_eq!(end, json!({"events":[],"next_seq":1027,"truncated":false}));
    assert!(root.list_job_names().unwrap().is_empty());
    println!("{{\"case\":\"event_ring_rollover\",\"status\":\"PASS\",\"synthetic_events_emitted\":1027,\"retained_events\":1024,\"stale_cursor_truncated\":true}}");
}

#[test]
fn evicted_terminal_events_are_pruned_and_report_truncation() {
    use std::os::unix::fs::OpenOptionsExt;
    let jobs = setting("HEARTHRUN_JOBS");
    let uid = rustix::process::geteuid().as_raw();
    assert_ne!(uid, 0);
    assert!(rustix::process::getgroups().unwrap().is_empty());
    let state = setting("HEARTHRUN_STREAM_TEST_RING").with_file_name(format!(
        "stream-eviction-{}",
        hearthrun_launcher::image::lower_hex(&crate::lifecycle::nonce().unwrap())
    ));
    super::terminal::bounded_work(&state);
    let fixture = setting("HEARTHRUN_STREAM_TEST_FIXTURE");
    let launcher = setting("HEARTHRUN_STREAM_TEST_BIN_DIR").join("hearthrun-launcher");
    let doctor = setting("HEARTHRUN_STREAM_TEST_DOCTOR");

    let (instance_id, policy_digest, environment) = {
        let initial = Scheduler::open(Config {
            state: state.clone(),
            root: Some(jobs.clone()),
            launcher: launcher.clone(),
            doctor: doctor.clone(),
        })
        .unwrap();
        (
            initial.store.instance_id().to_owned(),
            initial.policy_digest.clone(),
            initial.environment.clone(),
        )
    };
    let stage_id = "4".repeat(32);
    let stage_digest = prepare_empty_stage(&state, &stage_id);
    let profile = crate::profiles::install(&state, "example", &fixture).unwrap();

    // Seed 100 real committed results (MAX_RESULTS) so the 101st submission
    // triggers real production eviction + event-ring pruning in Scheduler::submit.
    let publisher = crate::artifacts::Publisher::open(&state).unwrap();
    let mut catalog_entries = Vec::with_capacity(100);
    let mut retained_ids = Vec::with_capacity(100);
    for idx in 0..100 {
        let job_id = format!("{:032x}", idx + 1);
        let request_id = format!("{:032x}", 0x20000 + idx);
        let submission = Submission {
            request_id: request_id.clone(),
            profile_id: "example".into(),
            stage_id: stage_id.clone(),
            argv: vec!["empty".into()],
            wall_ms: 1000,
        };
        let mut record = JobRecord::intent(
            instance_id.clone(),
            job_id.clone(),
            &submission,
            stage_digest.clone(),
            profile.digest.clone(),
            profile.image_digest.clone(),
            policy_digest.clone(),
            "2026-01-01T00:00:00Z".into(),
        )
        .unwrap();
        record.sequence = 5;
        record.state = "CANCELLED".into();
        record.launch_stage = "CLEANED".into();
        record.cleanup_confirmed = true;
        record.cancel_reason = Some("USER_CANCEL".into());
        let meta = json!({
            "v": 1,
            "job_id": job_id,
            "status": "CANCELLED",
            "cleanup_confirmed": true,
            "policy_sha256": policy_digest,
            "environment_id": environment,
            "exit_code": null,
            "signal": null,
            "stdout_truncated": false,
            "stderr_truncated": false,
            "artifacts": []
        });
        let committed = publisher.commit(&job_id, meta, None, b"", b"").unwrap();
        record.result_digest = Some(committed.result_digest);
        retained_ids.push(job_id.clone());
        catalog_entries.push(json!({
            "job_id": record.job_id,
            "request_id": record.request_id,
            "canonical_request_sha256": record.canonical_request_sha256,
        }));
        let rec_path = state.join("records").join(format!("{job_id}.json"));
        let mut f = std::fs::OpenOptions::new()
            .create_new(true)
            .write(true)
            .mode(0o600)
            .open(&rec_path)
            .unwrap();
        std::io::Write::write_all(&mut f, &serde_json::to_vec(&record).unwrap()).unwrap();
        f.sync_all().unwrap();
    }
    drop(publisher);
    catalog_entries.sort_by(|a, b| a["job_id"].as_str().cmp(&b["job_id"].as_str()));
    let catalog = json!({
        "v": 1,
        "instance_id": instance_id,
        "entries": catalog_entries,
    });
    let mut cat = std::fs::OpenOptions::new()
        .write(true)
        .truncate(true)
        .mode(0o600)
        .open(state.join("records").join("catalog.json"))
        .unwrap();
    std::io::Write::write_all(&mut cat, &serde_json::to_vec(&catalog).unwrap()).unwrap();
    cat.sync_all().unwrap();

    let mut scheduler = Scheduler::open(Config {
        state,
        root: Some(jobs),
        launcher,
        doctor,
    })
    .unwrap();
    for id in &retained_ids {
        assert!(scheduler.retention.is_retained(id));
        let rec = scheduler.records[id].clone();
        scheduler.emit(&rec);
    }

    // Trigger REAL production eviction via Scheduler::submit (101st job).
    let next_sub = Submission {
        request_id: "e".repeat(32),
        profile_id: "example".into(),
        stage_id,
        argv: vec!["empty".into()],
        wall_ms: 1000,
    };
    match scheduler.request(Request::Submit(next_sub)).resolve() {
        Reply::Success(_) => {}
        Reply::Error(err) => {
            panic!("101st submission should succeed after evicting oldest result: {err:?}")
        }
    }
    let evicted: Vec<_> = retained_ids
        .iter()
        .filter(|id| !scheduler.retention.is_retained(id))
        .cloned()
        .collect();
    assert_eq!(
        evicted.len(),
        1,
        "production submit should evict exactly one retained result"
    );
    let evicted_id = &evicted[0];
    assert!(
        !scheduler.events.contains_key(evicted_id),
        "production Scheduler::submit failed to prune event ring for evicted job {evicted_id}"
    );
    for id in &retained_ids {
        if id != evicted_id {
            assert!(
                scheduler.events.contains_key(id),
                "retained job {id} unexpectedly lost its event ring"
            );
        }
    }
    let page_evicted = |sched: &mut Scheduler, after_seq: u64| match sched
        .request(Request::Events {
            job_id: evicted_id.clone(),
            after_seq,
            limit: 100,
        })
        .resolve()
    {
        Reply::Success(data) => data,
        Reply::Error(error) => panic!("events page failed: {error:?}"),
    };
    let response = page_evicted(&mut scheduler, 0);
    assert_eq!(response, json!({"events":[],"next_seq":0,"truncated":true}));
    let caught_up = page_evicted(&mut scheduler, 5);
    assert_eq!(
        caught_up,
        json!({"events":[],"next_seq":5,"truncated":false})
    );
    println!("{{\"case\":\"evicted_event_pruning\",\"status\":\"PASS\",\"production_submit_evicted\":true,\"truncated_before_sequence\":true,\"caught_up_not_truncated\":true}}");
}

fn prepare_empty_stage(state: &Path, stage_id: &str) -> String {
    use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
    let stages_root = state.join("stages");
    let _ = std::fs::DirBuilder::new().mode(0o700).create(&stages_root);
    let stage_dir = stages_root.join(stage_id);
    std::fs::DirBuilder::new()
        .mode(0o700)
        .create(&stage_dir)
        .unwrap();
    std::fs::DirBuilder::new()
        .mode(0o700)
        .create(stage_dir.join("tree"))
        .unwrap();
    let files_bytes = b"[]";
    let digest = hearthrun_launcher::image::sha256(files_bytes);
    let manifest = json!({
        "v": 1,
        "stage_id": stage_id,
        "created": crate::staging::now().unwrap(),
        "files": [],
        "manifest_digest": digest,
    });
    let mut file = std::fs::OpenOptions::new()
        .create_new(true)
        .write(true)
        .mode(0o600)
        .open(stage_dir.join("manifest.json"))
        .unwrap();
    std::io::Write::write_all(&mut file, &serde_json::to_vec(&manifest).unwrap()).unwrap();
    file.sync_all().unwrap();
    digest
}

#[test]
fn storage_full_rejection_preserves_retained_results_and_events() {
    use std::os::unix::fs::OpenOptionsExt;
    let jobs = setting("HEARTHRUN_JOBS");
    let uid = rustix::process::geteuid().as_raw();
    assert_ne!(uid, 0);
    assert!(rustix::process::getgroups().unwrap().is_empty());
    let state = setting("HEARTHRUN_STREAM_TEST_RING").with_file_name(format!(
        "stream-storage-full-{}",
        hearthrun_launcher::image::lower_hex(&crate::lifecycle::nonce().unwrap())
    ));
    super::terminal::bounded_work(&state);
    let fixture = setting("HEARTHRUN_STREAM_TEST_FIXTURE");
    let launcher = setting("HEARTHRUN_STREAM_TEST_BIN_DIR").join("hearthrun-launcher");
    let doctor = setting("HEARTHRUN_STREAM_TEST_DOCTOR");

    let (instance_id, policy_digest, environment) = {
        let initial = Scheduler::open(Config {
            state: state.clone(),
            root: Some(jobs.clone()),
            launcher: launcher.clone(),
            doctor: doctor.clone(),
        })
        .unwrap();
        (
            initial.store.instance_id().to_owned(),
            initial.policy_digest.clone(),
            initial.environment.clone(),
        )
    };
    let stage_id = "4".repeat(32);
    let stage_digest = prepare_empty_stage(&state, &stage_id);
    let profile = crate::profiles::install(&state, "example", &fixture).unwrap();

    // Seed MAX_RECORDS (1,024) valid terminal records and 100 retained results
    // on disk before reopening the real Scheduler.
    let publisher = crate::artifacts::Publisher::open(&state).unwrap();
    let mut catalog_entries = Vec::with_capacity(crate::store::MAX_RECORDS);
    let mut retained_ids = Vec::with_capacity(100);
    for idx in 0..crate::store::MAX_RECORDS {
        let job_id = format!("{:032x}", idx + 1);
        let request_id = format!("{:032x}", 0x10000 + idx);
        let submission = Submission {
            request_id: request_id.clone(),
            profile_id: "example".into(),
            stage_id: stage_id.clone(),
            argv: vec!["empty".into()],
            wall_ms: 1000,
        };
        let mut record = JobRecord::intent(
            instance_id.clone(),
            job_id.clone(),
            &submission,
            stage_digest.clone(),
            profile.digest.clone(),
            profile.image_digest.clone(),
            policy_digest.clone(),
            "2026-01-01T00:00:00Z".into(),
        )
        .unwrap();
        record.sequence = 2;
        record.state = "CANCELLED".into();
        record.launch_stage = "CLEANED".into();
        record.cleanup_confirmed = true;
        record.cancel_reason = Some("USER_CANCEL".into());
        if idx < 100 {
            let meta = json!({
                "v": 1,
                "job_id": job_id,
                "status": "CANCELLED",
                "cleanup_confirmed": true,
                "policy_sha256": policy_digest,
                "environment_id": environment,
                "exit_code": null,
                "signal": null,
                "stdout_truncated": false,
                "stderr_truncated": false,
                "artifacts": []
            });
            let committed = publisher.commit(&job_id, meta, None, b"", b"").unwrap();
            record.result_digest = Some(committed.result_digest);
            retained_ids.push(job_id.clone());
        }
        catalog_entries.push(json!({
            "job_id": record.job_id,
            "request_id": record.request_id,
            "canonical_request_sha256": record.canonical_request_sha256,
        }));
        let rec_path = state.join("records").join(format!("{job_id}.json"));
        let mut f = std::fs::OpenOptions::new()
            .create_new(true)
            .write(true)
            .mode(0o600)
            .open(&rec_path)
            .unwrap();
        std::io::Write::write_all(&mut f, &serde_json::to_vec(&record).unwrap()).unwrap();
        f.sync_all().unwrap();
    }
    drop(publisher);
    catalog_entries.sort_by(|a, b| a["job_id"].as_str().cmp(&b["job_id"].as_str()));
    let catalog = json!({
        "v": 1,
        "instance_id": instance_id,
        "entries": catalog_entries,
    });
    let catalog_path = state.join("records").join("catalog.json");
    let mut cat = std::fs::OpenOptions::new()
        .write(true)
        .truncate(true)
        .mode(0o600)
        .open(&catalog_path)
        .unwrap();
    std::io::Write::write_all(&mut cat, &serde_json::to_vec(&catalog).unwrap()).unwrap();
    cat.sync_all().unwrap();

    let mut scheduler = Scheduler::open(Config {
        state: state.clone(),
        root: Some(jobs),
        launcher,
        doctor,
    })
    .unwrap();
    assert_eq!(scheduler.records.len(), crate::store::MAX_RECORDS);
    for id in &retained_ids {
        assert!(scheduler.retention.is_retained(id));
        let rec = scheduler.records[id].clone();
        scheduler.emit(&rec);
    }

    // Attempt request #1,025: durable identity store is full -> must return
    // STORAGE_FULL with ZERO eviction of any previously committed result or event ring.
    let overflow = Submission {
        request_id: "f".repeat(32),
        profile_id: "example".into(),
        stage_id,
        argv: vec!["empty".into()],
        wall_ms: 1000,
    };
    let reply = scheduler.request(Request::Submit(overflow)).resolve();
    match reply {
        Reply::Error(error) => assert_eq!(error.code, ErrorCode::StorageFull),
        Reply::Success(data) => panic!("expected STORAGE_FULL at MAX_RECORDS, got {data}"),
    }
    for id in &retained_ids {
        assert!(
            scheduler.retention.is_retained(id),
            "rejected STORAGE_FULL submit evicted retained result {id} from memory"
        );
        assert!(
            state.join("results").join(id).is_dir(),
            "rejected STORAGE_FULL submit deleted committed result directory {id} on disk"
        );
        assert!(
            !state.join("evicted").join(id).exists(),
            "rejected STORAGE_FULL submit wrote an eviction marker for {id}"
        );
        assert!(
            scheduler.events.contains_key(id),
            "rejected STORAGE_FULL submit wiped event ring for retained job {id}"
        );
    }
    let first_reply = scheduler
        .request(Request::Result(retained_ids[0].clone()))
        .resolve();
    assert!(
        matches!(first_reply, Reply::Success(_)),
        "oldest retained result became unreadable after rejected STORAGE_FULL submit"
    );
    println!("{{\"case\":\"storage_full_no_eviction\",\"status\":\"PASS\",\"retained_results_preserved\":100}}");
}
