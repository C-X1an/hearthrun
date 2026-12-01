//! Bounded private seqpacket control channel between the supervisor and launcher.
//! Clients and guests never receive either endpoint.

use rustix::fs::{self, FileType, OFlags};
use rustix::net::{
    self, sockopt, AddressFamily, RecvAncillaryBuffer, RecvAncillaryMessage, RecvFlags,
    ReturnFlags, SendAncillaryBuffer, SendAncillaryMessage, SendFlags, SocketFlags, SocketType,
    UCred,
};
use std::io::{self, IoSlice, IoSliceMut};
use std::os::fd::{AsFd, OwnedFd};

const PACKET_LEN: usize = 21;
pub const PREPARE: u8 = 1;
pub const EXECUTE: u8 = 2;
pub const READY: u8 = 3;
pub const EXIT: u8 = 4;
pub const FAULT: u8 = 5;

pub struct Packet {
    pub kind: u8,
    pub value: i32,
    pub descriptors: Vec<OwnedFd>,
    pub sender: Option<UCred>,
}

pub fn pair() -> io::Result<(OwnedFd, OwnedFd)> {
    let (parent, child) = net::socketpair(
        AddressFamily::UNIX,
        SocketType::SEQPACKET,
        SocketFlags::CLOEXEC,
        None,
    )?;
    // Kernel-supplied per-packet credentials identify the sender at send time,
    // unlike SO_PEERCRED on a socketpair created before the launcher was spawned.
    sockopt::set_socket_passcred(&parent, true)?;
    Ok((parent, child))
}

fn invalid(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message)
}

fn encode_control(nonce: &[u8; 16], kind: u8, value: i32) -> [u8; PACKET_LEN] {
    let mut data = [0; PACKET_LEN];
    data[0] = kind;
    data[1..17].copy_from_slice(nonce);
    data[17..].copy_from_slice(&value.to_be_bytes());
    data
}

pub fn send(
    socket: &impl AsFd,
    nonce: &[u8; 16],
    kind: u8,
    value: i32,
    descriptors: &[std::os::fd::BorrowedFd<'_>],
) -> io::Result<()> {
    if count(kind) != Some(descriptors.len()) {
        return Err(invalid("wrong descriptor count for control packet"));
    }
    let data = encode_control(nonce, kind, value);
    send_data(socket, &data, descriptors)
}

fn send_data(
    socket: &impl AsFd,
    data: &[u8],
    descriptors: &[std::os::fd::BorrowedFd<'_>],
) -> io::Result<()> {
    let mut buffer = [std::mem::MaybeUninit::uninit(); rustix::cmsg_space!(ScmRights(3))];
    let mut ancillary = SendAncillaryBuffer::new(&mut buffer);
    if !descriptors.is_empty() && !ancillary.push(SendAncillaryMessage::ScmRights(descriptors)) {
        return Err(invalid("control buffer rejected descriptors"));
    }
    let n = net::sendmsg(
        socket,
        &[IoSlice::new(data)],
        &mut ancillary,
        SendFlags::NOSIGNAL | SendFlags::DONTWAIT,
    )?;
    if n != data.len() {
        return Err(invalid("short control packet write"));
    }
    Ok(())
}

pub fn send_plain(socket: &impl AsFd, nonce: &[u8; 16], kind: u8, value: i32) -> io::Result<()> {
    send(socket, nonce, kind, value, &[])
}

fn count(kind: u8) -> Option<usize> {
    match kind {
        PREPARE => Some(3),
        READY => Some(1),
        EXECUTE | EXIT | FAULT => Some(0),
        _ => None,
    }
}

fn ordinary_length(_kind: u8, bytes: usize) -> bool {
    bytes == PACKET_LEN
}

fn validate_payload(
    data: &[u8],
    nonce: &[u8; 16],
    valid_length: fn(u8, usize) -> bool,
) -> io::Result<()> {
    if data.is_empty() || !valid_length(data[0], data.len()) || data[1..17] != nonce[..] {
        return Err(invalid("truncated or unauthenticated control packet"));
    }
    Ok(())
}

fn decode_value(data: &[u8]) -> i32 {
    i32::from_be_bytes(data[17..21].try_into().expect("validated packet length"))
}

struct Received<const N: usize> {
    data: [u8; N],
    descriptors: Vec<OwnedFd>,
    sender: Option<UCred>,
}

impl<const N: usize> Received<N> {
    fn into_packet(self) -> Packet {
        Packet {
            kind: self.data[0],
            value: decode_value(&self.data),
            descriptors: self.descriptors,
            sender: self.sender,
        }
    }
}

/// None means the nonblocking socket has no packet. EOF and every malformed
/// packet are errors. Received descriptors are always owned, including on reject.
pub fn receive(
    socket: &impl AsFd,
    nonce: &[u8; 16],
    expected_uid: Option<u32>,
) -> io::Result<Option<Packet>> {
    Ok(
        receive_data::<PACKET_LEN>(socket, nonce, expected_uid, ordinary_length, count)?
            .map(Received::into_packet),
    )
}

fn receive_data<const N: usize>(
    socket: &impl AsFd,
    nonce: &[u8; 16],
    expected_uid: Option<u32>,
    valid_length: fn(u8, usize) -> bool,
    descriptor_count: fn(u8) -> Option<usize>,
) -> io::Result<Option<Received<N>>> {
    let mut data = [0; N];
    let mut control =
        [std::mem::MaybeUninit::uninit(); rustix::cmsg_space!(ScmRights(3), ScmCredentials(1))];
    let mut ancillary = RecvAncillaryBuffer::new(&mut control);
    let msg = match net::recvmsg(
        socket,
        &mut [IoSliceMut::new(&mut data)],
        &mut ancillary,
        RecvFlags::DONTWAIT | RecvFlags::CMSG_CLOEXEC,
    ) {
        Ok(msg) => msg,
        Err(rustix::io::Errno::AGAIN | rustix::io::Errno::INTR) => return Ok(None),
        Err(error) => return Err(error.into()),
    };
    if msg.bytes == 0 {
        return Err(io::Error::new(
            io::ErrorKind::UnexpectedEof,
            "control peer closed",
        ));
    }
    if msg.bytes > N
        || msg
            .flags
            .intersects(ReturnFlags::TRUNC | ReturnFlags::CTRUNC)
    {
        return Err(invalid("truncated or unauthenticated control packet"));
    }
    validate_payload(&data[..msg.bytes], nonce, valid_length)?;
    let mut descriptors = Vec::new();
    let mut rights_seen = false;
    let mut sender = None;
    for item in ancillary.drain() {
        match item {
            RecvAncillaryMessage::ScmRights(rights) if !rights_seen => {
                rights_seen = true;
                descriptors.extend(rights);
            }
            RecvAncillaryMessage::ScmCredentials(cred) if sender.is_none() => sender = Some(cred),
            _ => return Err(invalid("unrecognized ancillary control message")),
        }
    }
    match (expected_uid, sender.as_ref()) {
        (Some(uid), Some(cred)) if cred.uid.as_raw() == uid => {}
        (None, None) => {}
        _ => return Err(invalid("control sender credentials did not match")),
    }
    let kind = data[0];
    if descriptor_count(kind) != Some(descriptors.len()) {
        return Err(invalid("invalid control packet type or descriptor count"));
    }
    Ok(Some(Received {
        data,
        descriptors,
        sender,
    }))
}

/// Opt-in test-artifact transport. This does not authenticate a particular init
/// PID or change terminal completion: those checks belong to the lifecycle.
#[cfg(all(
    feature = "guest-rusage-verification",
    target_os = "linux",
    target_pointer_width = "64"
))]
pub mod guest_rusage {
    use super::*;

    const METRICS_PACKET_LEN: usize = 45;
    pub const EXIT_WITH_METRICS: u8 = 6;

    /// Kernel wait4 counters for the selected guest child, supplied by trusted
    /// init. Includes pre-exec preparation and Linux descendant accounting;
    /// max RSS is a high-water value, not summed live job RSS.
    #[derive(Clone, Copy, Debug, Eq, PartialEq)]
    pub struct Metrics {
        pub wait4_user_cpu_us: u64,
        pub wait4_system_cpu_us: u64,
        pub wait4_max_rss_bytes: u64,
    }

    /// Ordinary packets have no metrics. The original Packet API is unchanged.
    pub struct VerificationPacket {
        pub packet: Packet,
        pub metrics: Option<Metrics>,
    }

    pub(super) fn valid_length(kind: u8, bytes: usize) -> bool {
        if kind == EXIT_WITH_METRICS {
            bytes == METRICS_PACKET_LEN
        } else {
            ordinary_length(kind, bytes)
        }
    }

    pub(super) fn descriptor_count(kind: u8) -> Option<usize> {
        if kind == EXIT_WITH_METRICS {
            Some(0)
        } else {
            count(kind)
        }
    }

    pub(super) fn encode(
        nonce: &[u8; 16],
        raw_status: i32,
        metrics: Metrics,
    ) -> [u8; METRICS_PACKET_LEN] {
        let mut data = [0; METRICS_PACKET_LEN];
        data[..PACKET_LEN].copy_from_slice(&encode_control(nonce, EXIT_WITH_METRICS, raw_status));
        data[21..29].copy_from_slice(&metrics.wait4_user_cpu_us.to_be_bytes());
        data[29..37].copy_from_slice(&metrics.wait4_system_cpu_us.to_be_bytes());
        data[37..45].copy_from_slice(&metrics.wait4_max_rss_bytes.to_be_bytes());
        data
    }

    /// Called only after kind-specific length and nonce validation.
    pub(super) fn decode_metrics(data: &[u8]) -> Option<Metrics> {
        if data[0] != EXIT_WITH_METRICS {
            return None;
        }
        let counter = |range: std::ops::Range<usize>| {
            u64::from_be_bytes(data[range].try_into().expect("validated metrics length"))
        };
        Some(Metrics {
            wait4_user_cpu_us: counter(21..29),
            wait4_system_cpu_us: counter(29..37),
            wait4_max_rss_bytes: counter(37..45),
        })
    }

    /// Sends exactly 45 bytes and no descriptors. raw_status preserves the
    /// existing unmodified wait status; counters must already be checked by init.
    pub fn send_exit_with_metrics(
        socket: &impl AsFd,
        nonce: &[u8; 16],
        raw_status: i32,
        metrics: Metrics,
    ) -> io::Result<()> {
        send_data(socket, &encode(nonce, raw_status, metrics), &[])
    }

    /// Requires the same expected sender UID as the supervisor's ordinary
    /// receiver. The caller must additionally require the confirmed init PID
    /// before treating metrics as a trusted lifecycle observation.
    pub fn receive_with_metrics(
        socket: &impl AsFd,
        nonce: &[u8; 16],
        expected_uid: u32,
    ) -> io::Result<Option<VerificationPacket>> {
        Ok(receive_data::<METRICS_PACKET_LEN>(
            socket,
            nonce,
            Some(expected_uid),
            valid_length,
            descriptor_count,
        )?
        .map(|received| {
            let metrics = decode_metrics(&received.data);
            VerificationPacket {
                packet: received.into_packet(),
                metrics,
            }
        }))
    }
}

pub fn validate_output_descriptor(fd: &impl AsFd, expected_uid: u32) -> io::Result<()> {
    let st = fs::fstat(fd)?;
    if FileType::from_raw_mode(st.st_mode) != FileType::Directory
        || st.st_uid != expected_uid
        || st.st_mode & 0o777 != 0o700
        || fs::fstatfs(fd)?.f_type as u64 != 0x0102_1994
        || !fs::fcntl_getfl(fd)?.contains(OFlags::PATH | OFlags::DIRECTORY)
        || !rustix::io::fcntl_getfd(fd)?.contains(rustix::io::FdFlags::CLOEXEC)
    {
        return Err(invalid(
            "output descriptor is not the required private tmpfs directory",
        ));
    }
    Ok(())
}

#[cfg(test)]
#[path = "wire_tests.rs"]
mod tests;
