//! Linux process forensics and socket-to-PID resolution.
//!
//! Resolves a network 5-tuple to the owning socket inode (via `/proc/net/{tcp,tcp6,udp,udp6}`),
//! finds the PID via `/proc/<pid>/fd` (with UID-filtered fast path), and extracts
//! complete forensics: executable path, deleted binary detection, cmdline, cwd,
//! UID/username, GID/groupname, process ancestry chain, cached SHA-256 hash,
//! and cached `dpkg-query` system package owner.

use std::collections::HashMap;
use std::ffi::CStr;
use std::fs;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::os::unix::fs::MetadataExt;
use std::path::Path;
use std::process::Command;
use std::sync::RwLock;

use crate::models::{AncestorProcess, Direction, ProcessInfo, Protocol};
use crate::sha256::sha256_file_hex;

#[derive(Debug, Clone)]
struct BinaryCacheEntry {
    dev: u64,
    ino: u64,
    mtime: i64,
    sha256: Option<String>,
    package_name: Option<String>,
}

pub struct ProcessResolver {
    binary_cache: RwLock<HashMap<String, BinaryCacheEntry>>,
    uid_cache: RwLock<HashMap<u32, String>>,
    gid_cache: RwLock<HashMap<u32, String>>,
}

impl ProcessResolver {
    pub fn new() -> Self {
        Self {
            binary_cache: RwLock::new(HashMap::new()),
            uid_cache: RwLock::new(HashMap::new()),
            gid_cache: RwLock::new(HashMap::new()),
        }
    }

    /// Resolve full process metadata for an intercepted network packet.
    pub fn resolve_packet_process(
        &self,
        direction: Direction,
        protocol: Protocol,
        src_ip: IpAddr,
        src_port: u16,
        dst_ip: IpAddr,
        dst_port: u16,
        nfq_uid: Option<u32>,
        nfq_gid: Option<u32>,
    ) -> ProcessInfo {
        let (local_ip, local_port, remote_ip, remote_port) = match direction {
            Direction::Outbound => (src_ip, src_port, dst_ip, dst_port),
            Direction::Inbound => (dst_ip, dst_port, src_ip, src_port),
        };

        let inode = find_socket_inode(protocol, local_ip, local_port, remote_ip, remote_port);
        let pid = inode.and_then(|ino| find_pid_by_socket_inode(ino, nfq_uid));

        if let Some(pid) = pid {
            let mut info = self.inspect_pid(pid);
            if info.uid.is_none() {
                info.uid = nfq_uid;
            }
            if info.gid.is_none() {
                info.gid = nfq_gid;
            }
            if info.username.is_empty() {
                if let Some(u) = info.uid {
                    info.username = self.resolve_username(u);
                }
            }
            if info.groupname.is_empty() {
                if let Some(g) = info.gid {
                    info.groupname = self.resolve_groupname(g);
                }
            }
            return info;
        }

        // Fallback when process exited very quickly or kernel originated packet
        let username = nfq_uid
            .map(|u| self.resolve_username(u))
            .unwrap_or_else(|| "unknown".to_string());
        let groupname = nfq_gid
            .map(|g| self.resolve_groupname(g))
            .unwrap_or_else(|| "unknown".to_string());

        let fallback_name = if direction == Direction::Inbound {
            format!("incoming/{}:{local_port}", protocol.as_str())
        } else if nfq_uid == Some(0) {
            "kernel/root-socket".to_string()
        } else {
            "unknown-process".to_string()
        };

        ProcessInfo {
            pid: None,
            ppid: None,
            name: fallback_name,
            exe_path: String::new(),
            exe_deleted: false,
            cmdline: Vec::new(),
            cwd: String::new(),
            uid: nfq_uid,
            username,
            gid: nfq_gid,
            groupname,
            sha256: None,
            package_name: None,
            ancestry: Vec::new(),
        }
    }

    /// Inspect a live PID from `/proc/<pid>`.
    pub fn inspect_pid(&self, pid: u32) -> ProcessInfo {
        let proc_dir = format!("/proc/{pid}");
        let name = fs::read_to_string(format!("{proc_dir}/comm"))
            .map(|s| s.trim().to_string())
            .unwrap_or_else(|_| format!("pid-{pid}"));

        let raw_exe = fs::read_link(format!("{proc_dir}/exe"))
            .map(|p| p.to_string_lossy().into_owned())
            .unwrap_or_default();

        let (exe_path, exe_deleted) = if let Some(stripped) = raw_exe.strip_suffix(" (deleted)") {
            (stripped.to_string(), true)
        } else {
            (raw_exe, false)
        };

        let cmdline = fs::read(format!("{proc_dir}/cmdline"))
            .map(|bytes| {
                bytes
                    .split(|&b| b == 0)
                    .filter(|s| !s.is_empty())
                    .map(|s| String::from_utf8_lossy(s).into_owned())
                    .collect::<Vec<_>>()
            })
            .unwrap_or_default();

        let cwd = fs::read_link(format!("{proc_dir}/cwd"))
            .map(|p| p.to_string_lossy().into_owned())
            .unwrap_or_default();

        let (ppid, uid, gid) = parse_proc_status(pid);
        let username = uid
            .map(|u| self.resolve_username(u))
            .unwrap_or_else(|| "unknown".to_string());
        let groupname = gid
            .map(|g| self.resolve_groupname(g))
            .unwrap_or_else(|| "unknown".to_string());

        let (sha256, package_name) = if !exe_path.is_empty() && !exe_deleted {
            self.inspect_binary_cached(&exe_path)
        } else {
            (None, None)
        };

        let ancestry = build_ancestry(ppid);

        ProcessInfo {
            pid: Some(pid),
            ppid,
            name,
            exe_path,
            exe_deleted,
            cmdline,
            cwd,
            uid,
            username,
            gid,
            groupname,
            sha256,
            package_name,
            ancestry,
        }
    }

    fn inspect_binary_cached(&self, exe_path: &str) -> (Option<String>, Option<String>) {
        let path = Path::new(exe_path);
        let Ok(meta) = fs::metadata(path) else {
            return (None, None);
        };
        let dev = meta.dev();
        let ino = meta.ino();
        let mtime = meta.mtime();

        if let Ok(cache) = self.binary_cache.read() {
            if let Some(entry) = cache.get(exe_path) {
                if entry.dev == dev && entry.ino == ino && entry.mtime == mtime {
                    return (entry.sha256.clone(), entry.package_name.clone());
                }
            }
        }

        // Only hash files up to 150 MB to keep packet inspection responsive
        let sha256 = if meta.len() <= 150 * 1024 * 1024 {
            sha256_file_hex(path).ok()
        } else {
            None
        };
        let package_name = lookup_dpkg_owner(exe_path);

        if let Ok(mut cache) = self.binary_cache.write() {
            if cache.len() > 2048 {
                cache.clear();
            }
            cache.insert(
                exe_path.to_string(),
                BinaryCacheEntry {
                    dev,
                    ino,
                    mtime,
                    sha256: sha256.clone(),
                    package_name: package_name.clone(),
                },
            );
        }

        (sha256, package_name)
    }

    pub fn resolve_username(&self, uid: u32) -> String {
        if let Ok(cache) = self.uid_cache.read() {
            if let Some(name) = cache.get(&uid) {
                return name.clone();
            }
        }
        let name = lookup_passwd_name(uid).unwrap_or_else(|| format!("uid:{uid}"));
        if let Ok(mut cache) = self.uid_cache.write() {
            cache.insert(uid, name.clone());
        }
        name
    }

    pub fn resolve_groupname(&self, gid: u32) -> String {
        if let Ok(cache) = self.gid_cache.read() {
            if let Some(name) = cache.get(&gid) {
                return name.clone();
            }
        }
        let name = lookup_group_name(gid).unwrap_or_else(|| format!("gid:{gid}"));
        if let Ok(mut cache) = self.gid_cache.write() {
            cache.insert(gid, name.clone());
        }
        name
    }
}

fn parse_proc_status(pid: u32) -> (Option<u32>, Option<u32>, Option<u32>) {
    let Ok(text) = fs::read_to_string(format!("/proc/{pid}/status")) else {
        return (None, None, None);
    };
    let mut ppid = None;
    let mut uid = None;
    let mut gid = None;
    for line in text.lines() {
        if let Some(rest) = line.strip_prefix("PPid:") {
            ppid = rest.trim().parse::<u32>().ok();
        } else if let Some(rest) = line.strip_prefix("Uid:") {
            uid = rest.split_whitespace().next().and_then(|v| v.parse().ok());
        } else if let Some(rest) = line.strip_prefix("Gid:") {
            gid = rest.split_whitespace().next().and_then(|v| v.parse().ok());
        }
        if ppid.is_some() && uid.is_some() && gid.is_some() {
            break;
        }
    }
    (ppid, uid, gid)
}

fn build_ancestry(mut current_ppid: Option<u32>) -> Vec<AncestorProcess> {
    let mut chain = Vec::new();
    for _ in 0..8 {
        let Some(pid) = current_ppid else {
            break;
        };
        if pid == 0 {
            break;
        }
        let name = fs::read_to_string(format!("/proc/{pid}/comm"))
            .map(|s| s.trim().to_string())
            .unwrap_or_else(|_| format!("pid-{pid}"));
        let exe_path = fs::read_link(format!("/proc/{pid}/exe"))
            .map(|p| p.to_string_lossy().into_owned())
            .unwrap_or_default();
        chain.push(AncestorProcess {
            pid,
            name,
            exe_path,
        });
        if pid == 1 {
            break;
        }
        let (next_ppid, _, _) = parse_proc_status(pid);
        if next_ppid == Some(pid) {
            break;
        }
        current_ppid = next_ppid;
    }
    chain
}

fn lookup_dpkg_owner(exe_path: &str) -> Option<String> {
    // Try both the direct path and merged-/usr canonical path
    let candidates = vec![
        exe_path.to_string(),
        exe_path
            .strip_prefix("/usr")
            .unwrap_or(exe_path)
            .to_string(),
    ];
    for candidate in candidates {
        if candidate.is_empty() {
            continue;
        }
        let output = Command::new("dpkg-query")
            .args(["-S", &candidate])
            .output()
            .ok()?;
        if output.status.success() {
            let stdout = String::from_utf8_lossy(&output.stdout);
            if let Some(first_line) = stdout.lines().next() {
                if let Some((pkg, _)) = first_line.split_once(':') {
                    return Some(pkg.trim().to_string());
                }
            }
        }
    }
    None
}

fn lookup_passwd_name(uid: u32) -> Option<String> {
    let mut pwd: libc::passwd = unsafe { std::mem::zeroed() };
    let mut result: *mut libc::passwd = std::ptr::null_mut();
    let mut buf = vec![0u8; 1024];
    let rc = unsafe {
        libc::getpwuid_r(
            uid,
            &mut pwd,
            buf.as_mut_ptr() as *mut libc::c_char,
            buf.len(),
            &mut result,
        )
    };
    if rc == 0 && !result.is_null() && !pwd.pw_name.is_null() {
        let name = unsafe { CStr::from_ptr(pwd.pw_name) }
            .to_string_lossy()
            .into_owned();
        Some(name)
    } else {
        None
    }
}

fn lookup_group_name(gid: u32) -> Option<String> {
    let mut grp: libc::group = unsafe { std::mem::zeroed() };
    let mut result: *mut libc::group = std::ptr::null_mut();
    let mut buf = vec![0u8; 1024];
    let rc = unsafe {
        libc::getgrgid_r(
            gid,
            &mut grp,
            buf.as_mut_ptr() as *mut libc::c_char,
            buf.len(),
            &mut result,
        )
    };
    if rc == 0 && !result.is_null() && !grp.gr_name.is_null() {
        let name = unsafe { CStr::from_ptr(grp.gr_name) }
            .to_string_lossy()
            .into_owned();
        Some(name)
    } else {
        None
    }
}

/// Find the socket inode in `/proc/net/{tcp,tcp6,udp,udp6}` matching the 4-tuple.
fn find_socket_inode(
    protocol: Protocol,
    local_ip: IpAddr,
    local_port: u16,
    remote_ip: IpAddr,
    remote_port: u16,
) -> Option<u64> {
    let paths: &[&str] = match (protocol, local_ip) {
        (Protocol::Tcp, IpAddr::V4(_)) => &["/proc/net/tcp", "/proc/net/tcp6"],
        (Protocol::Tcp, IpAddr::V6(_)) => &["/proc/net/tcp6"],
        (Protocol::Udp, IpAddr::V4(_)) => &["/proc/net/udp", "/proc/net/udp6"],
        (Protocol::Udp, IpAddr::V6(_)) => &["/proc/net/udp6"],
        _ => return None,
    };

    let mut fallback_inode: Option<u64> = None;

    for path in paths {
        let Ok(content) = fs::read_to_string(path) else {
            continue;
        };
        let is_v6 = path.ends_with('6');
        for line in content.lines().skip(1) {
            let cols: Vec<&str> = line.split_whitespace().collect();
            if cols.len() < 10 {
                continue;
            }
            let Some((l_ip, l_port)) = parse_proc_net_addr(cols[1], is_v6) else {
                continue;
            };
            if l_port != local_port {
                continue;
            }
            let Some((r_ip, r_port)) = parse_proc_net_addr(cols[2], is_v6) else {
                continue;
            };
            let Ok(inode) = cols[9].parse::<u64>() else {
                continue;
            };
            if inode == 0 {
                continue;
            }

            let local_matches = ips_equivalent(l_ip, local_ip) || l_ip.is_unspecified();
            let remote_matches = ips_equivalent(r_ip, remote_ip) && r_port == remote_port;

            if local_matches && remote_matches {
                return Some(inode);
            }

            // For UDP or Inbound TCP LISTEN sockets, remote is often 0.0.0.0:0
            if local_matches && r_port == 0 && r_ip.is_unspecified() && fallback_inode.is_none() {
                fallback_inode = Some(inode);
            }
        }
    }

    fallback_inode
}

fn ips_equivalent(a: IpAddr, b: IpAddr) -> bool {
    if a == b {
        return true;
    }
    match (a, b) {
        (IpAddr::V6(v6), IpAddr::V4(v4)) | (IpAddr::V4(v4), IpAddr::V6(v6)) => {
            v6.to_ipv4_mapped() == Some(v4)
        }
        _ => false,
    }
}

fn parse_proc_net_addr(token: &str, is_v6: bool) -> Option<(IpAddr, u16)> {
    let (ip_hex, port_hex) = token.split_once(':')?;
    let port = u16::from_str_radix(port_hex, 16).ok()?;
    if !is_v6 {
        if ip_hex.len() != 8 {
            return None;
        }
        let v = u32::from_str_radix(ip_hex, 16).ok()?;
        let bytes = v.to_ne_bytes();
        Some((IpAddr::V4(Ipv4Addr::from(bytes)), port))
    } else {
        if ip_hex.len() != 32 {
            return None;
        }
        let mut bytes = [0u8; 16];
        for i in 0..4 {
            let chunk = u32::from_str_radix(&ip_hex[i * 8..(i + 1) * 8], 16).ok()?;
            bytes[i * 4..(i + 1) * 4].copy_from_slice(&chunk.to_ne_bytes());
        }
        Some((IpAddr::V6(Ipv6Addr::from(bytes)), port))
    }
}

/// Find PID owning `socket:[<inode>]`, filtering by UID first when available for speed.
fn find_pid_by_socket_inode(inode: u64, hint_uid: Option<u32>) -> Option<u32> {
    let target = format!("socket:[{inode}]");

    if let Some(uid) = hint_uid {
        if let Some(pid) = scan_proc_for_socket(&target, Some(uid)) {
            return Some(pid);
        }
    }
    scan_proc_for_socket(&target, None)
}

fn scan_proc_for_socket(target_link: &str, filter_uid: Option<u32>) -> Option<u32> {
    let entries = fs::read_dir("/proc").ok()?;
    for entry in entries.flatten() {
        let name = entry.file_name();
        let Some(name_str) = name.to_str() else {
            continue;
        };
        if !name_str.bytes().all(|b| b.is_ascii_digit()) {
            continue;
        }
        let Ok(pid) = name_str.parse::<u32>() else {
            continue;
        };

        if let Some(want_uid) = filter_uid {
            if let Ok(meta) = entry.metadata() {
                if meta.uid() != want_uid {
                    continue;
                }
            }
        }

        let fd_dir = format!("/proc/{pid}/fd");
        let Ok(fds) = fs::read_dir(&fd_dir) else {
            continue;
        };
        for fd in fds.flatten() {
            if let Ok(link) = fs::read_link(fd.path()) {
                if link.to_string_lossy() == target_link {
                    return Some(pid);
                }
            }
        }
    }
    None
}
