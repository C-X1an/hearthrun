//! Retained result budgets and crash-safe eviction markers.
use crate::artifacts::{CommittedResult, Publisher, MAX_ARTIFACT_BYTES, MAX_STREAM_BYTES};
use crate::staging::private_dir;
use crate::store::{JobRecord, MAX_RECORDS};
use hearthrun_domain::{protocol::valid_sha256, JobId};
use rustix::fd::AsFd;
use rustix::fs::{self, AtFlags, Dir, FileType, Mode, OFlags, ResolveFlags};
use std::collections::BTreeMap;
use std::fs::File;
use std::io::{self, Read, Seek, Write};
use std::path::Path;
use std::sync::Arc;
use std::time::SystemTime;

const MAX_BYTES: u64 = 1024 * 1024 * 1024;
const MAX_RESULTS: usize = 100;
const RESERVATION: u64 = MAX_ARTIFACT_BYTES + 2 * MAX_STREAM_BYTES as u64 + 65_536;
const RESOLVE: ResolveFlags = ResolveFlags::BENEATH
    .union(ResolveFlags::NO_SYMLINKS)
    .union(ResolveFlags::NO_MAGICLINKS)
    .union(ResolveFlags::NO_XDEV);

#[cfg(all(test, feature = "native-verification"))]
#[path = "../../../tests/fault/retention.rs"]
mod faults;

// Verification changes only the result of the exclusive marker-create call.
// The normal-build macro expands to the original syscall expression unchanged.
#[cfg(all(test, feature = "native-verification"))]
macro_rules! create_eviction_marker {
    ($operation:expr) => {
        match faults::before("marker create") {
            Ok(()) => ($operation).map_err(io::Error::from),
            Err(error) => Err(error),
        }
    };
}

#[cfg(not(all(test, feature = "native-verification")))]
macro_rules! create_eviction_marker {
    ($operation:expr) => {
        $operation
    };
}

fn bad(detail: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, detail)
}

fn open_subdir(parent: &impl AsFd, name: &str) -> io::Result<rustix::fd::OwnedFd> {
    let fd = fs::openat2(
        parent,
        name,
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
        Mode::empty(),
        RESOLVE,
    )?;
    let stat = fs::fstat(&fd)?;
    if stat.st_uid != rustix::process::geteuid().as_raw() || stat.st_mode & 0o777 != 0o700 {
        return Err(bad("untrusted retention directory"));
    }
    Ok(fd)
}

fn names(parent: &impl AsFd, remaining: &mut usize) -> io::Result<Vec<String>> {
    let mut dir = Dir::read_from(parent)?;
    let mut list = Vec::new();
    while let Some(entry) = dir.read() {
        let entry = entry?;
        let name = entry
            .file_name()
            .to_str()
            .map_err(|_| bad("non-UTF8 result path"))?;
        if matches!(name, "." | "..") {
            continue;
        }
        *remaining = remaining
            .checked_sub(1)
            .ok_or_else(|| bad("result directory exceeds inventory budget"))?;
        list.push(name.to_owned());
    }
    Ok(list)
}

fn remove_tree(
    parent: &impl AsFd,
    name: &str,
    depth: usize,
    remaining: &mut usize,
) -> io::Result<()> {
    if depth > 12 {
        return Err(bad("result depth exceeds bounds"));
    }
    let dir = open_subdir(parent, name)?;
    for entry in names(&dir, remaining)? {
        let stat = fs::statat(&dir, &entry, AtFlags::SYMLINK_NOFOLLOW)?;
        match FileType::from_raw_mode(stat.st_mode) {
            FileType::Directory => remove_tree(&dir, &entry, depth + 1, remaining)?,
            FileType::RegularFile if stat.st_nlink == 1 => {
                #[cfg(all(test, feature = "native-verification"))]
                faults::before("result file unlink")?;
                fs::unlinkat(&dir, &entry, AtFlags::empty())?
            }
            _ => return Err(bad("unrecognized entry while removing owned result")),
        }
    }
    #[cfg(all(test, feature = "native-verification"))]
    faults::before("result directory unlink")?;
    fs::unlinkat(parent, name, AtFlags::REMOVEDIR)?;
    #[cfg(all(test, feature = "native-verification"))]
    faults::before("result parent fsync")?;
    fs::fsync(parent)?;
    Ok(())
}

struct Footprint {
    bytes: u64,
    committed: SystemTime,
    readers: Arc<()>,
}

#[derive(Eq, PartialEq)]
struct MarkerIdentity {
    digest: String,
    device: u64,
    inode: u64,
}

fn validate_marker(mut file: File, digest: &str) -> io::Result<(File, MarkerIdentity)> {
    let stat = fs::fstat(&file)?;
    if FileType::from_raw_mode(stat.st_mode) != FileType::RegularFile
        || stat.st_uid != rustix::process::geteuid().as_raw()
        || stat.st_mode & 0o077 != 0
        || stat.st_nlink != 1
        || stat.st_size != 64
        || !valid_sha256(digest)
    {
        return Err(bad("result eviction marker is corrupt"));
    }
    let mut bytes = Vec::new();
    Read::take(&mut file, 65).read_to_end(&mut bytes)?;
    if bytes != digest.as_bytes() {
        return Err(bad("result eviction marker is corrupt"));
    }
    Ok((
        file,
        MarkerIdentity {
            digest: digest.into(),
            device: stat.st_dev,
            inode: stat.st_ino,
        },
    ))
}

pub struct Retention {
    root: rustix::fd::OwnedFd,
    kept: BTreeMap<String, Footprint>,
    // Store owns at most MAX_RECORDS job identities. Confirmation belongs only
    // to this owner and exact validated marker inode; visible bytes are not it.
    confirmed: BTreeMap<String, MarkerIdentity>,
}

impl Retention {
    pub fn open(state: &Path) -> io::Result<Self> {
        let state = private_dir(state)?;
        #[cfg(all(test, feature = "native-verification"))]
        faults::before("evicted directory create")?;
        match fs::mkdirat(&state, "evicted", Mode::RWXU) {
            Ok(()) | Err(rustix::io::Errno::EXIST) => {}
            Err(error) => return Err(error.into()),
        }
        let root = open_subdir(&state, "evicted")?;
        // Reopening an existing name must also finish a prior uncertain mkdir.
        #[cfg(all(test, feature = "native-verification"))]
        faults::before("marker directory open fsync")?;
        fs::fsync(&root)?;
        #[cfg(all(test, feature = "native-verification"))]
        faults::before("state root open fsync")?;
        fs::fsync(&state)?;
        Ok(Self {
            root,
            kept: BTreeMap::new(),
            confirmed: BTreeMap::new(),
        })
    }

    fn read_marker(&self, id: &str, digest: &str) -> io::Result<Option<(File, MarkerIdentity)>> {
        JobId::parse(id).map_err(|_| bad("invalid result ID"))?;
        let fd = match fs::openat2(
            &self.root,
            id,
            OFlags::RDONLY | OFlags::CLOEXEC | OFlags::NONBLOCK,
            Mode::empty(),
            RESOLVE,
        ) {
            Ok(fd) => fd,
            Err(rustix::io::Errno::NOENT) => return Ok(None),
            Err(error) => return Err(error.into()),
        };
        validate_marker(File::from(fd), digest).map(Some)
    }

    pub fn evicted(&self, id: &str, digest: &str) -> io::Result<bool> {
        // Keep the read path free of persistence work. An uncertain valid
        // marker leaves the still-accounted prior result available to readers;
        // malformed markers remain errors rather than becoming absence.
        Ok(match self.read_marker(id, digest)? {
            Some((_, identity)) => self.confirmed.get(id) == Some(&identity),
            None => false,
        })
    }

    fn confirm_marker(&mut self, id: &str, file: File, identity: MarkerIdentity) -> io::Result<()> {
        if !self.confirmed.contains_key(id) && self.confirmed.len() >= MAX_RECORDS {
            return Err(bad("result eviction confirmations exceed journal bounds"));
        }
        #[cfg(all(test, feature = "native-verification"))]
        faults::before("marker file fsync")?;
        file.sync_all()?;
        // Bind the persisted descriptor to the directory entry being synced.
        let named = fs::statat(&self.root, id, AtFlags::SYMLINK_NOFOLLOW)?;
        if named.st_dev != identity.device
            || named.st_ino != identity.inode
            || FileType::from_raw_mode(named.st_mode) != FileType::RegularFile
            || named.st_uid != rustix::process::geteuid().as_raw()
            || named.st_mode & 0o077 != 0
            || named.st_nlink != 1
            || named.st_size != 64
        {
            return Err(bad("result eviction marker name changed"));
        }
        #[cfg(all(test, feature = "native-verification"))]
        faults::before("marker directory fsync")?;
        fs::fsync(&self.root)?;
        self.confirmed.insert(id.into(), identity);
        Ok(())
    }

    fn confirm_evicted(&mut self, id: &str, digest: &str) -> io::Result<bool> {
        let Some((file, identity)) = self.read_marker(id, digest)? else {
            return Ok(false);
        };
        if self.confirmed.get(id) != Some(&identity) {
            self.confirm_marker(id, file, identity)?;
        }
        Ok(true)
    }

    pub fn remember(&mut self, item: &CommittedResult) -> io::Result<()> {
        let bytes = item.stdout_size
            + item.stderr_size
            + item
                .artifacts
                .iter()
                .map(|artifact| artifact.size_bytes)
                .sum::<u64>()
            + serde_json::to_vec(&item.metadata)?.len() as u64;
        self.kept.insert(
            item.job_id.clone(),
            Footprint {
                bytes,
                committed: SystemTime::now(),
                readers: Arc::new(()),
            },
        );
        Ok(())
    }

    pub fn pin(&self, id: &str) -> io::Result<Arc<()>> {
        let footprint = self
            .kept
            .get(id)
            .ok_or_else(|| bad("retained result is absent from accounting"))?;
        Ok(Arc::clone(&footprint.readers))
    }

    pub fn is_retained(&self, id: &str) -> bool {
        self.kept.contains_key(id)
    }

    pub fn discard_uncommitted(&self, publisher: &Publisher, job: &JobRecord) -> io::Result<()> {
        JobId::parse(&job.job_id).map_err(|_| bad("invalid unpublished result ID"))?;
        if job.state != "EXPORTING" || !job.cleanup_confirmed || job.result_digest.is_some() {
            return Err(bad("published or live result cannot be discarded"));
        }
        let parent = publisher.result_parent().map_err(io::Error::other)?;
        remove_tree(&parent, &job.job_id, 0, &mut 2048)
    }

    pub fn reconcile(
        &mut self,
        publisher: &Publisher,
        records: &BTreeMap<String, JobRecord>,
    ) -> io::Result<()> {
        if records.len() > MAX_RECORDS {
            return Err(bad("retained result owners exceed journal bounds"));
        }
        // Complete every marker persistence check before changing accounting or
        // removing even an otherwise stale bundle. Failed sync leaves no new
        // acknowledgement and all previously committed bundle bytes intact.
        for record in records.values() {
            if let Some(digest) = &record.result_digest {
                self.confirm_evicted(&record.job_id, digest)?;
            }
        }
        let parent = publisher.result_parent().map_err(io::Error::other)?;
        let entries = names(&parent, &mut 512)?;
        let mut stale = Vec::new();
        for name in entries {
            let id = if let Some(suffix) = name.strip_prefix(".tmp-") {
                let (id, nonce) = suffix
                    .split_once('-')
                    .ok_or_else(|| bad("unrecognized result stage"))?;
                JobId::parse(nonce).map_err(|_| bad("unrecognized result stage nonce"))?;
                id
            } else {
                name.as_str()
            };
            JobId::parse(id).map_err(|_| bad("unrecognized retained result"))?;
            let record = records
                .get(id)
                .ok_or_else(|| bad("result has no journal owner"))?;
            open_subdir(&parent, &name)?;
            if id != name
                || record.result_digest.is_none()
                || self.evicted(id, record.result_digest.as_deref().unwrap_or_default())?
            {
                stale.push(name);
            }
        }
        for record in records.values() {
            if let Some(digest) = &record.result_digest {
                if !self.evicted(&record.job_id, digest)? {
                    let result = publisher
                        .read_result(&record.job_id, digest)
                        .map_err(io::Error::other)?;
                    if result.metadata["status"] != persistent_outcome(&record.state)
                        || result.metadata["policy_sha256"] != record.policy_digest
                    {
                        return Err(bad("result does not match terminal journal"));
                    }
                    self.remember(&result)?;
                    // Linux mtime orders commits across supervisor restarts.
                    let dir = File::from(open_subdir(&parent, &result.job_id)?);
                    self.kept
                        .get_mut(&result.job_id)
                        .expect("record just inserted")
                        .committed = dir.metadata()?.modified()?;
                }
            }
        }
        for name in stale {
            remove_tree(&parent, &name, 0, &mut 2048)?;
        }
        Ok(())
    }

    pub fn make_room(
        &mut self,
        publisher: &Publisher,
        records: &BTreeMap<String, JobRecord>,
        reservations: usize,
    ) -> io::Result<()> {
        let parent = publisher.result_parent().map_err(io::Error::other)?;
        while self.kept.len() + reservations > MAX_RESULTS
            || self.kept.values().map(|value| value.bytes).sum::<u64>()
                + reservations as u64 * RESERVATION
                > MAX_BYTES
        {
            let id = self
                .kept
                .iter()
                .min_by_key(|(_, value)| value.committed)
                .filter(|(_, value)| Arc::strong_count(&value.readers) == 1)
                .map(|(id, _)| id.clone())
                .ok_or_else(|| {
                    io::Error::new(
                        io::ErrorKind::WouldBlock,
                        "result storage is temporarily reserved",
                    )
                })?;
            let digest = records
                .get(&id)
                .and_then(|record| record.result_digest.as_ref())
                .ok_or_else(|| bad("result eviction has no committed journal owner"))?;
            if !self.confirm_evicted(&id, digest)? {
                if !valid_sha256(digest) {
                    return Err(bad("invalid result eviction digest"));
                }
                // Never overwrite uncertain/partial bytes from a previous call.
                let mut file = File::from(create_eviction_marker!(fs::openat2(
                    &self.root,
                    id.as_str(),
                    OFlags::RDWR
                        | OFlags::CREATE
                        | OFlags::EXCL
                        | OFlags::CLOEXEC
                        | OFlags::NONBLOCK,
                    Mode::RUSR | Mode::WUSR,
                    RESOLVE,
                ))?);
                #[cfg(all(test, feature = "native-verification"))]
                faults::before_marker_write(&mut file, digest.as_bytes())?;
                file.write_all(digest.as_bytes())?;
                file.rewind()?;
                let (file, identity) = validate_marker(file, digest)?;
                self.confirm_marker(&id, file, identity)?;
            }
            remove_tree(&parent, &id, 0, &mut 2048)?;
            self.kept.remove(&id);
        }
        Ok(())
    }
}

pub fn persistent_outcome(state: &str) -> &str {
    if state == "TIMED_OUT" {
        "FAILED"
    } else {
        state
    }
}
