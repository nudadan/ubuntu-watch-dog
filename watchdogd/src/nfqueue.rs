//! Pure-Rust Linux Netlink NFQUEUE client (`AF_NETLINK` / `NETLINK_NETFILTER`).
//!
//! Communicates directly with the Linux kernel's `nfnetlink_queue` subsystem
//! without requiring C development headers (`libnetfilter-queue-dev`).

use std::ffi::CStr;
use std::io;
use std::os::fd::RawFd;
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::{Arc, Mutex};

use anyhow::{anyhow, Context, Result};

use crate::models::{Direction, Verdict};

// Netlink / NFNL constants from linux/netlink.h & linux/netfilter/nfnetlink_queue.h
const NETLINK_NETFILTER: libc::c_int = 12;
const SOL_NETLINK: libc::c_int = 270;
const NETLINK_NO_ENOBUFS: libc::c_int = 5;

const NFNL_SUBSYS_QUEUE: u16 = 3;
const NFNETLINK_V0: u8 = 0;

const NFQNL_MSG_PACKET: u8 = 0;
const NFQNL_MSG_VERDICT: u8 = 1;
const NFQNL_MSG_CONFIG: u8 = 2;

const NFQNL_CFG_CMD_BIND: u8 = 1;
const NFQNL_CFG_CMD_UNBIND: u8 = 2;
const NFQNL_CFG_CMD_PF_BIND: u8 = 3;
const NFQNL_CFG_CMD_PF_UNBIND: u8 = 4;

const NFQNL_COPY_PACKET: u8 = 2;

// Config attributes
const NFQA_CFG_CMD: u16 = 1;
const NFQA_CFG_PARAMS: u16 = 2;
const NFQA_CFG_QUEUE_MAXLEN: u16 = 3;
const NFQA_CFG_MASK: u16 = 4;
const NFQA_CFG_FLAGS: u16 = 5;

// Config flags
const NFQA_CFG_F_FAIL_OPEN: u32 = 1 << 0;
const NFQA_CFG_F_UID_GID: u32 = 1 << 3;

// Packet / Verdict attributes (exact values from <linux/netfilter/nfnetlink_queue.h>)
const NFQA_PACKET_HDR: u16 = 1;
const NFQA_VERDICT_HDR: u16 = 2;
const NFQA_MARK: u16 = 3;
const NFQA_IFINDEX_INDEV: u16 = 5;
const NFQA_IFINDEX_OUTDEV: u16 = 6;
const NFQA_PAYLOAD: u16 = 10;
const NFQA_UID: u16 = 16;
const NFQA_GID: u16 = 17;

// Netfilter hooks
const NF_INET_LOCAL_IN: u8 = 1;
const NF_INET_LOCAL_OUT: u8 = 3;

// Netfilter verdicts
const NF_DROP: u32 = 0;
const NF_ACCEPT: u32 = 1;

const NLM_F_REQUEST: u16 = 0x01;
const NLM_F_ACK: u16 = 0x04;
const NLMSG_ERROR: u16 = 0x02;
const NLMSG_DONE: u16 = 0x03;

#[allow(dead_code)]
#[derive(Debug, Clone)]
pub struct NfqPacket {
    pub packet_id: u32,
    pub hw_protocol: u16,
    pub hook: u8,
    pub direction: Direction,
    pub indev: u32,
    pub outdev: u32,
    pub interface: String,
    pub uid: Option<u32>,
    pub gid: Option<u32>,
    pub mark: u32,
    pub payload: Vec<u8>,
}

/// Thread-safe handle for sending verdicts back to the kernel for a specific queue.
#[derive(Clone)]
pub struct VerdictSender {
    fd: RawFd,
    queue_num: u16,
    seq: Arc<AtomicU32>,
    send_lock: Arc<Mutex<()>>,
}

impl VerdictSender {
    pub fn send_verdict(&self, packet_id: u32, verdict: Verdict) -> Result<()> {
        let nf_verdict = match verdict {
            Verdict::Allow => NF_ACCEPT,
            Verdict::Deny => NF_DROP,
        };

        let mut msg = NetlinkBuilder::new(
            (NFNL_SUBSYS_QUEUE << 8) | (NFQNL_MSG_VERDICT as u16),
            NLM_F_REQUEST,
            self.seq.fetch_add(1, Ordering::Relaxed),
            libc::AF_UNSPEC as u8,
            self.queue_num,
        );

        // struct nfqnl_msg_verdict_hdr { __be32 verdict; __be32 id; }
        let mut vhdr = [0u8; 8];
        vhdr[0..4].copy_from_slice(&nf_verdict.to_be_bytes());
        vhdr[4..8].copy_from_slice(&packet_id.to_be_bytes());
        msg.put_attr(NFQA_VERDICT_HDR, &vhdr);

        let bytes = msg.finish();
        let _guard = self.send_lock.lock().unwrap();
        send_netlink(self.fd, &bytes)?;
        Ok(())
    }
}

pub struct NfQueue {
    fd: RawFd,
    queue_num: u16,
    seq: Arc<AtomicU32>,
    send_lock: Arc<Mutex<()>>,
}

impl NfQueue {
    pub fn open(queue_num: u16, copy_range: u32, queue_maxlen: u32) -> Result<Self> {
        let fd = unsafe { libc::socket(libc::AF_NETLINK, libc::SOCK_RAW, NETLINK_NETFILTER) };
        if fd < 0 {
            return Err(anyhow!(
                "Failed to open NETLINK_NETFILTER socket (requires root / CAP_NET_ADMIN): {}",
                io::Error::last_os_error()
            ));
        }

        // Bind socket
        let mut addr: libc::sockaddr_nl = unsafe { std::mem::zeroed() };
        addr.nl_family = libc::AF_NETLINK as u16;
        addr.nl_pid = 0;
        addr.nl_groups = 0;

        let ret = unsafe {
            libc::bind(
                fd,
                &addr as *const libc::sockaddr_nl as *const libc::sockaddr,
                std::mem::size_of::<libc::sockaddr_nl>() as libc::socklen_t,
            )
        };
        if ret < 0 {
            let err = io::Error::last_os_error();
            unsafe { libc::close(fd) };
            return Err(anyhow!("Failed to bind NFQUEUE netlink socket: {err}"));
        }

        // Avoid ENOBUFS errors under burst traffic and increase recv buffer to 4MB
        let one: libc::c_int = 1;
        unsafe {
            libc::setsockopt(
                fd,
                SOL_NETLINK,
                NETLINK_NO_ENOBUFS,
                &one as *const _ as *const libc::c_void,
                std::mem::size_of::<libc::c_int>() as libc::socklen_t,
            );
            let rcvbuf: libc::c_int = 4 * 1024 * 1024;
            libc::setsockopt(
                fd,
                libc::SOL_SOCKET,
                libc::SO_RCVBUFFORCE,
                &rcvbuf as *const _ as *const libc::c_void,
                std::mem::size_of::<libc::c_int>() as libc::socklen_t,
            );
            // Set a 500ms recv timeout so worker loops check shutdown flag cleanly
            let tv = libc::timeval {
                tv_sec: 0,
                tv_usec: 500_000,
            };
            libc::setsockopt(
                fd,
                libc::SOL_SOCKET,
                libc::SO_RCVTIMEO,
                &tv as *const _ as *const libc::c_void,
                std::mem::size_of::<libc::timeval>() as libc::socklen_t,
            );
        }

        let nfq = Self {
            fd,
            queue_num,
            seq: Arc::new(AtomicU32::new(1)),
            send_lock: Arc::new(Mutex::new(())),
        };

        // Best-effort unbind/bind PF_INET & PF_INET6 (modern kernels ignore PF_BIND, safe to send)
        let _ = nfq.send_cfg_cmd(NFQNL_CFG_CMD_PF_UNBIND, libc::AF_INET as u16);
        let _ = nfq.send_cfg_cmd(NFQNL_CFG_CMD_PF_BIND, libc::AF_INET as u16);
        let _ = nfq.send_cfg_cmd(NFQNL_CFG_CMD_PF_UNBIND, libc::AF_INET6 as u16);
        let _ = nfq.send_cfg_cmd(NFQNL_CFG_CMD_PF_BIND, libc::AF_INET6 as u16);

        // Bind to queue number
        nfq.send_cfg_cmd(NFQNL_CFG_CMD_BIND, 0)
            .with_context(|| format!("Failed to bind NFQUEUE #{queue_num}"))?;

        // Set copy mode, queue max length, and fail-open + UID/GID flags
        nfq.configure_params(copy_range, queue_maxlen)
            .with_context(|| format!("Failed to configure NFQUEUE #{queue_num}"))?;

        Ok(nfq)
    }

    pub fn verdict_sender(&self) -> VerdictSender {
        VerdictSender {
            fd: self.fd,
            queue_num: self.queue_num,
            seq: Arc::clone(&self.seq),
            send_lock: Arc::clone(&self.send_lock),
        }
    }

    fn send_cfg_cmd(&self, command: u8, pf: u16) -> Result<()> {
        let mut msg = NetlinkBuilder::new(
            (NFNL_SUBSYS_QUEUE << 8) | (NFQNL_MSG_CONFIG as u16),
            NLM_F_REQUEST | NLM_F_ACK,
            self.seq.fetch_add(1, Ordering::Relaxed),
            libc::AF_UNSPEC as u8,
            self.queue_num,
        );

        // struct nfqnl_msg_config_cmd { u8 command; u8 _pad; __be16 pf; }
        let mut cmd = [0u8; 4];
        cmd[0] = command;
        cmd[1] = 0;
        cmd[2..4].copy_from_slice(&pf.to_be_bytes());
        msg.put_attr(NFQA_CFG_CMD, &cmd);

        let bytes = msg.finish();
        send_netlink(self.fd, &bytes)?;
        self.read_ack()
    }

    fn configure_params(&self, copy_range: u32, queue_maxlen: u32) -> Result<()> {
        let mut msg = NetlinkBuilder::new(
            (NFNL_SUBSYS_QUEUE << 8) | (NFQNL_MSG_CONFIG as u16),
            NLM_F_REQUEST | NLM_F_ACK,
            self.seq.fetch_add(1, Ordering::Relaxed),
            libc::AF_UNSPEC as u8,
            self.queue_num,
        );

        // struct nfqnl_msg_config_params { __be32 copy_range; u8 copy_mode; }
        let mut params = [0u8; 5];
        params[0..4].copy_from_slice(&copy_range.to_be_bytes());
        params[4] = NFQNL_COPY_PACKET;
        msg.put_attr(NFQA_CFG_PARAMS, &params);

        // Queue max length
        msg.put_attr(NFQA_CFG_QUEUE_MAXLEN, &queue_maxlen.to_be_bytes());

        // Flags: FAIL_OPEN + UID_GID
        let flags = NFQA_CFG_F_FAIL_OPEN | NFQA_CFG_F_UID_GID;
        msg.put_attr(NFQA_CFG_FLAGS, &flags.to_be_bytes());
        msg.put_attr(NFQA_CFG_MASK, &flags.to_be_bytes());

        let bytes = msg.finish();
        send_netlink(self.fd, &bytes)?;
        self.read_ack()
    }

    fn read_ack(&self) -> Result<()> {
        let mut buf = [0u8; 4096];
        let n = unsafe {
            libc::recv(
                self.fd,
                buf.as_mut_ptr() as *mut libc::c_void,
                buf.len(),
                0,
            )
        };
        if n < 16 {
            return Err(anyhow!(
                "Failed reading NFQUEUE netlink ACK: {}",
                io::Error::last_os_error()
            ));
        }
        let nlmsg_type = u16::from_ne_bytes([buf[4], buf[5]]);
        if nlmsg_type == NLMSG_ERROR && n >= 20 {
            let err_code = i32::from_ne_bytes([buf[16], buf[17], buf[18], buf[19]]);
            if err_code != 0 {
                let extra = if -err_code == libc::EPERM {
                    " (queue sudah dipakai proses watchdogd lain atau kurang izin root)"
                } else {
                    ""
                };
                return Err(anyhow!(
                    "NFQUEUE netlink error {}: {}{extra}",
                    -err_code,
                    io::Error::from_raw_os_error(-err_code)
                ));
            }
        }
        Ok(())
    }

    /// Receive packets from the queue. Returns empty Vec on timeout (EAGAIN/EWOULDBLOCK).
    pub fn recv_packets(&self, buf: &mut [u8]) -> Result<Vec<NfqPacket>> {
        let n = unsafe {
            libc::recv(
                self.fd,
                buf.as_mut_ptr() as *mut libc::c_void,
                buf.len(),
                0,
            )
        };
        if n < 0 {
            let err = io::Error::last_os_error();
            if err.kind() == io::ErrorKind::WouldBlock
                || err.kind() == io::ErrorKind::TimedOut
                || err.kind() == io::ErrorKind::Interrupted
            {
                return Ok(Vec::new());
            }
            return Err(anyhow!("NFQUEUE recv failed: {err}"));
        }

        let total = n as usize;
        let mut packets = Vec::new();
        let mut pos = 0usize;

        while pos + 16 <= total {
            let nlmsg_len = u32::from_ne_bytes([
                buf[pos],
                buf[pos + 1],
                buf[pos + 2],
                buf[pos + 3],
            ]) as usize;
            let nlmsg_type = u16::from_ne_bytes([buf[pos + 4], buf[pos + 5]]);

            if nlmsg_len < 16 || pos + nlmsg_len > total {
                break;
            }

            if nlmsg_type == NLMSG_DONE {
                break;
            }

            let subsys = nlmsg_type >> 8;
            let msg_type = (nlmsg_type & 0xff) as u8;

            if subsys == NFNL_SUBSYS_QUEUE && msg_type == NFQNL_MSG_PACKET {
                // Header: nlmsghdr (16 bytes) + nfgenmsg (4 bytes) = 20 bytes
                if nlmsg_len >= 20 {
                    if let Some(pkt) = parse_nfq_packet(&buf[pos + 20..pos + nlmsg_len]) {
                        packets.push(pkt);
                    }
                }
            }

            pos += align4(nlmsg_len);
        }

        Ok(packets)
    }
}

impl Drop for NfQueue {
    fn drop(&mut self) {
        let _ = self.send_cfg_cmd(NFQNL_CFG_CMD_UNBIND, 0);
        unsafe { libc::close(self.fd) };
    }
}

fn parse_nfq_packet(attrs: &[u8]) -> Option<NfqPacket> {
    let mut packet_id: Option<u32> = None;
    let mut hw_protocol: u16 = 0;
    let mut hook: u8 = NF_INET_LOCAL_OUT;
    let mut indev: u32 = 0;
    let mut outdev: u32 = 0;
    let mut uid: Option<u32> = None;
    let mut gid: Option<u32> = None;
    let mut mark: u32 = 0;
    let mut payload: Vec<u8> = Vec::new();

    let mut pos = 0usize;
    while pos + 4 <= attrs.len() {
        let nla_len = u16::from_ne_bytes([attrs[pos], attrs[pos + 1]]) as usize;
        let nla_type = u16::from_ne_bytes([attrs[pos + 2], attrs[pos + 3]]) & 0x3FFF;
        if nla_len < 4 || pos + nla_len > attrs.len() {
            break;
        }
        let val = &attrs[pos + 4..pos + nla_len];

        match nla_type {
            NFQA_PACKET_HDR if val.len() >= 7 => {
                packet_id = Some(u32::from_be_bytes([val[0], val[1], val[2], val[3]]));
                hw_protocol = u16::from_be_bytes([val[4], val[5]]);
                hook = val[6];
            }
            NFQA_IFINDEX_INDEV if val.len() >= 4 => {
                indev = u32::from_be_bytes([val[0], val[1], val[2], val[3]]);
            }
            NFQA_IFINDEX_OUTDEV if val.len() >= 4 => {
                outdev = u32::from_be_bytes([val[0], val[1], val[2], val[3]]);
            }
            NFQA_UID if val.len() >= 4 => {
                uid = Some(u32::from_be_bytes([val[0], val[1], val[2], val[3]]));
            }
            NFQA_GID if val.len() >= 4 => {
                gid = Some(u32::from_be_bytes([val[0], val[1], val[2], val[3]]));
            }
            NFQA_MARK if val.len() >= 4 => {
                mark = u32::from_be_bytes([val[0], val[1], val[2], val[3]]);
            }
            NFQA_PAYLOAD => {
                payload = val.to_vec();
            }
            _ => {}
        }

        pos += align4(nla_len);
    }

    let packet_id = packet_id?;
    let direction = if hook == NF_INET_LOCAL_IN {
        Direction::Inbound
    } else {
        Direction::Outbound
    };

    let ifindex = match direction {
        Direction::Inbound => {
            if indev != 0 {
                indev
            } else {
                outdev
            }
        }
        Direction::Outbound => {
            if outdev != 0 {
                outdev
            } else {
                indev
            }
        }
    };
    let interface = ifindex_to_name(ifindex);

    Some(NfqPacket {
        packet_id,
        hw_protocol,
        hook,
        direction,
        indev,
        outdev,
        interface,
        uid,
        gid,
        mark,
        payload,
    })
}

fn ifindex_to_name(ifindex: u32) -> String {
    if ifindex == 0 {
        return String::new();
    }
    let mut name_buf = [0 as libc::c_char; libc::IFNAMSIZ];
    let ptr = unsafe { libc::if_indextoname(ifindex, name_buf.as_mut_ptr()) };
    if ptr.is_null() {
        format!("if{ifindex}")
    } else {
        unsafe { CStr::from_ptr(ptr) }
            .to_string_lossy()
            .into_owned()
    }
}

fn align4(n: usize) -> usize {
    (n + 3) & !3
}

fn send_netlink(fd: RawFd, data: &[u8]) -> Result<()> {
    let mut dest: libc::sockaddr_nl = unsafe { std::mem::zeroed() };
    dest.nl_family = libc::AF_NETLINK as u16;
    dest.nl_pid = 0; // kernel
    dest.nl_groups = 0;

    let sent = unsafe {
        libc::sendto(
            fd,
            data.as_ptr() as *const libc::c_void,
            data.len(),
            0,
            &dest as *const libc::sockaddr_nl as *const libc::sockaddr,
            std::mem::size_of::<libc::sockaddr_nl>() as libc::socklen_t,
        )
    };
    if sent < 0 {
        return Err(anyhow!(
            "Failed to send Netlink message: {}",
            io::Error::last_os_error()
        ));
    }
    Ok(())
}

struct NetlinkBuilder {
    buf: Vec<u8>,
}

impl NetlinkBuilder {
    fn new(nlmsg_type: u16, flags: u16, seq: u32, nfgen_family: u8, res_id: u16) -> Self {
        let mut buf = Vec::with_capacity(128);
        // struct nlmsghdr (16 bytes)
        buf.extend_from_slice(&0u32.to_ne_bytes()); // nlmsg_len (filled in finish)
        buf.extend_from_slice(&nlmsg_type.to_ne_bytes());
        buf.extend_from_slice(&flags.to_ne_bytes());
        buf.extend_from_slice(&seq.to_ne_bytes());
        buf.extend_from_slice(&0u32.to_ne_bytes()); // nlmsg_pid

        // struct nfgenmsg (4 bytes)
        buf.push(nfgen_family);
        buf.push(NFNETLINK_V0);
        buf.extend_from_slice(&res_id.to_be_bytes()); // big-endian queue_num

        Self { buf }
    }

    fn put_attr(&mut self, attr_type: u16, value: &[u8]) {
        let nla_len = (4 + value.len()) as u16;
        self.buf.extend_from_slice(&nla_len.to_ne_bytes());
        self.buf.extend_from_slice(&attr_type.to_ne_bytes());
        self.buf.extend_from_slice(value);
        let pad = align4(nla_len as usize) - (nla_len as usize);
        for _ in 0..pad {
            self.buf.push(0);
        }
    }

    fn finish(mut self) -> Vec<u8> {
        let len = self.buf.len() as u32;
        self.buf[0..4].copy_from_slice(&len.to_ne_bytes());
        self.buf
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn push_nla(buf: &mut Vec<u8>, attr_type: u16, val: &[u8]) {
        let nla_len = (4 + val.len()) as u16;
        buf.extend_from_slice(&nla_len.to_ne_bytes());
        buf.extend_from_slice(&attr_type.to_ne_bytes());
        buf.extend_from_slice(val);
        let pad = align4(nla_len as usize) - (nla_len as usize);
        buf.resize(buf.len() + pad, 0);
    }

    #[test]
    fn test_parse_nfq_packet_kernel_attrs() {
        let mut attrs = Vec::new();
        // NFQA_PACKET_HDR (1): packet_id=42, hw_proto=0x0800, hook=NF_INET_LOCAL_OUT(3)
        let mut hdr = [0u8; 7];
        hdr[0..4].copy_from_slice(&42u32.to_be_bytes());
        hdr[4..6].copy_from_slice(&0x0800u16.to_be_bytes());
        hdr[6] = NF_INET_LOCAL_OUT;
        push_nla(&mut attrs, 1, &hdr);

        // NFQA_HWADDR (9) must NOT overwrite payload
        push_nla(&mut attrs, 9, &[0, 6, 0, 0, 1, 2, 3, 4, 5, 6, 0, 0]);
        // NFQA_PAYLOAD (10)
        push_nla(&mut attrs, 10, &[0x45, 0x00, 0x00, 0x28]);
        // NFQA_UID (16) = 1000, NFQA_GID (17) = 1000
        push_nla(&mut attrs, 16, &1000u32.to_be_bytes());
        push_nla(&mut attrs, 17, &1000u32.to_be_bytes());

        let pkt = parse_nfq_packet(&attrs).expect("should parse nfq attrs");
        assert_eq!(pkt.packet_id, 42);
        assert_eq!(pkt.direction, Direction::Outbound);
        assert_eq!(pkt.payload, vec![0x45, 0x00, 0x00, 0x28]);
        assert_eq!(pkt.uid, Some(1000));
        assert_eq!(pkt.gid, Some(1000));
    }
}
