//! Network enrichment engine:
//! - `/etc/services` port-to-service resolution
//! - IP address scope classification (Loopback, LAN, CGNAT, Link-Local, Public)
//! - SO_MARK-exempt Reverse DNS (PTR) lookup
//! - SO_MARK-exempt GeoIP / ASN / ISP lookup with in-memory cache
//! - Legitimacy / Risk assessment engine

use std::collections::HashMap;
use std::fs;
use std::io::{Read, Write};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, TcpStream, UdpSocket};
use std::os::fd::AsRawFd;
use std::sync::RwLock;
use std::time::{Duration, Instant};

use crate::models::{Direction, GeoInfo, ProcessInfo, Protocol, RiskLevel};
use crate::nft::WATCHDOG_SO_MARK;

struct GeoCacheItem {
    info: GeoInfo,
    expires_at: Instant,
}

struct PtrCacheItem {
    hostname: Option<String>,
    expires_at: Instant,
}

pub struct Enricher {
    services: HashMap<(u16, String), String>,
    geo_cache: RwLock<HashMap<String, GeoCacheItem>>,
    ptr_cache: RwLock<HashMap<String, PtrCacheItem>>,
}

impl Enricher {
    pub fn new() -> Self {
        Self {
            services: load_etc_services(),
            geo_cache: RwLock::new(HashMap::new()),
            ptr_cache: RwLock::new(HashMap::new()),
        }
    }

    pub fn lookup_service(&self, port: u16, proto: Protocol) -> Option<String> {
        let key = (port, proto.as_str());
        self.services.get(&key).cloned().or_else(|| match port {
            53 => Some("dns".to_string()),
            80 => Some("http".to_string()),
            443 => Some("https".to_string()),
            22 => Some("ssh".to_string()),
            123 => Some("ntp".to_string()),
            853 => Some("dot".to_string()),
            5353 => Some("mdns".to_string()),
            _ => None,
        })
    }

    pub fn geo_cache_len(&self) -> usize {
        self.geo_cache.read().map(|m| m.len()).unwrap_or(0)
    }

    pub fn seed_geo_cache(&self, info: GeoInfo) {
        if let Ok(mut map) = self.geo_cache.write() {
            map.insert(
                info.ip.clone(),
                GeoCacheItem {
                    info,
                    expires_at: Instant::now() + Duration::from_secs(7 * 86400),
                },
            );
        }
    }

    /// Classify an IP locally and optionally perform a fast SO_MARK-exempt GeoIP/ASN lookup.
    pub fn lookup_geo(&self, ip: IpAddr, enable_remote: bool) -> (GeoInfo, bool) {
        let ip_str = ip.to_string();
        let (is_private, scope) = classify_ip(ip);

        if is_private {
            return (
                GeoInfo {
                    ip: ip_str,
                    is_private: true,
                    network_scope: scope.to_string(),
                    country: None,
                    country_code: None,
                    city: None,
                    isp: Some(scope.to_string()),
                    org: Some("Local / Private Network".to_string()),
                    asn: None,
                },
                false,
            );
        }

        if let Ok(map) = self.geo_cache.read() {
            if let Some(item) = map.get(&ip_str) {
                if item.expires_at > Instant::now() {
                    return (item.info.clone(), false);
                }
            }
        }

        let mut info = GeoInfo {
            ip: ip_str.clone(),
            is_private: false,
            network_scope: scope.to_string(),
            ..Default::default()
        };

        let mut freshly_fetched = false;
        if enable_remote {
            if let Some(remote) = fetch_geoip_marked(&ip_str) {
                info = remote;
                freshly_fetched = true;
            }
        }

        if let Ok(mut map) = self.geo_cache.write() {
            if map.len() > 4096 {
                let now = Instant::now();
                map.retain(|_, v| v.expires_at > now);
            }
            let ttl = if freshly_fetched {
                Duration::from_secs(24 * 3600)
            } else {
                Duration::from_secs(120)
            };
            map.insert(
                ip_str,
                GeoCacheItem {
                    info: info.clone(),
                    expires_at: Instant::now() + ttl,
                },
            );
        }

        (info, freshly_fetched)
    }

    /// Perform a fast SO_MARK-exempt Reverse DNS (PTR) lookup with caching.
    pub fn lookup_ptr(&self, ip: IpAddr, enabled: bool) -> Option<String> {
        if !enabled {
            return None;
        }
        let ip_str = ip.to_string();
        if let Ok(map) = self.ptr_cache.read() {
            if let Some(item) = map.get(&ip_str) {
                if item.expires_at > Instant::now() {
                    return item.hostname.clone();
                }
            }
        }

        let ptr = resolve_ptr_marked(ip);

        if let Ok(mut map) = self.ptr_cache.write() {
            if map.len() > 4096 {
                let now = Instant::now();
                map.retain(|_, v| v.expires_at > now);
            }
            map.insert(
                ip_str,
                PtrCacheItem {
                    hostname: ptr.clone(),
                    expires_at: Instant::now() + Duration::from_secs(600),
                },
            );
        }
        ptr
    }
}

pub fn classify_ip(ip: IpAddr) -> (bool, &'static str) {
    match ip {
        IpAddr::V4(v4) => {
            if v4.is_loopback() {
                (true, "Loopback (localhost)")
            } else if v4.is_private() {
                (true, "Private LAN (RFC1918)")
            } else if v4.is_link_local() {
                (true, "Link-Local (169.254/16)")
            } else if v4.is_multicast() {
                (true, "Multicast")
            } else if v4.is_broadcast() {
                (true, "Broadcast")
            } else if is_cgnat(v4) {
                (true, "Carrier-Grade NAT (100.64/10)")
            } else if v4.is_unspecified() {
                (true, "Unspecified (0.0.0.0)")
            } else {
                (false, "Public Internet")
            }
        }
        IpAddr::V6(v6) => {
            if v6.is_loopback() {
                (true, "Loopback (::1)")
            } else if v6.is_multicast() {
                (true, "Multicast IPv6")
            } else if is_ipv6_ula(v6) {
                (true, "Unique Local IPv6 (fc00::/7)")
            } else if is_ipv6_link_local(v6) {
                (true, "Link-Local IPv6 (fe80::/10)")
            } else if v6.is_unspecified() {
                (true, "Unspecified (::)")
            } else {
                (false, "Public Internet (IPv6)")
            }
        }
    }
}

fn is_cgnat(v4: Ipv4Addr) -> bool {
    let o = v4.octets();
    o[0] == 100 && (o[1] & 0b1100_0000) == 64
}

fn is_ipv6_ula(v6: Ipv6Addr) -> bool {
    (v6.segments()[0] & 0xfe00) == 0xfc00
}

fn is_ipv6_link_local(v6: Ipv6Addr) -> bool {
    (v6.segments()[0] & 0xffc0) == 0xfe80
}

/// Evaluate security heuristics to help the user decide if traffic is legitimate.
pub fn assess_risk(
    direction: Direction,
    dst_port: u16,
    hostname: Option<&str>,
    geo: &GeoInfo,
    process: &ProcessInfo,
) -> (RiskLevel, Vec<String>) {
    let mut score: i32 = 0;
    let mut reasons = Vec::new();

    if process.exe_deleted {
        score += 5;
        reasons.push("BAHAYA: Binary aplikasi sudah dihapus dari disk saat berjalan".to_string());
    }

    let tmp_dirs = ["/tmp/", "/var/tmp/", "/dev/shm/", "/run/shm/"];
    if tmp_dirs.iter().any(|p| process.exe_path.starts_with(p)) {
        score += 4;
        reasons.push(format!(
            "Binary berjalan dari direktori sementara ({})",
            process.exe_path
        ));
    }

    if process.pid.is_none() && !geo.is_private {
        score += 3;
        reasons.push("Proses asal tidak dapat diidentifikasi (socket singkat/kernel)".to_string());
    }

    if direction == Direction::Inbound && !geo.is_private {
        score += 3;
        reasons.push("Koneksi MASUK (Inbound) berasal dari alamat IP publik".to_string());
    }

    let shells = ["bash", "sh", "dash", "zsh", "nc", "ncat", "netcat", "socat"];
    if shells.contains(&process.name.as_str()) && !geo.is_private {
        score += 3;
        reasons.push(format!(
            "Shell/utilitas jaringan ({}) melakukan koneksi ke internet publik",
            process.name
        ));
    }

    if !geo.is_private && hostname.is_none() {
        score += 2;
        reasons.push("Tujuan berupa alamat IP langsung tanpa nama domain/DNS".to_string());
    }

    if !process.exe_path.is_empty() && process.package_name.is_none() {
        score += 1;
        reasons.push("Binary tidak terdaftar sebagai paket resmi sistem (dpkg)".to_string());
    }

    if process.uid == Some(0) && !geo.is_private && !matches!(dst_port, 53 | 80 | 123 | 443 | 853) {
        score += 2;
        reasons.push(format!(
            "Proses berjalan sebagai root menuju port non-standar ({dst_port})"
        ));
    }

    let common_ports = [22, 53, 80, 123, 443, 465, 587, 853, 993, 995, 5228, 5353];
    if !geo.is_private && !common_ports.contains(&dst_port) && dst_port != 0 {
        score += 1;
        reasons.push(format!("Menggunakan port tidak umum ({dst_port})"));
    }

    // Reassuring positive signals when score is low
    if let Some(ref pkg) = process.package_name {
        reasons.push(format!("Paket sistem terverifikasi: {pkg}"));
    }
    if geo.is_private {
        reasons.push(format!("Tujuan berada di jaringan lokal ({})", geo.network_scope));
    } else if let Some(host) = hostname {
        if dst_port == 443 {
            reasons.push(format!("Koneksi HTTPS terenkripsi ke {host}"));
        }
    }

    let level = if score >= 4 {
        RiskLevel::High
    } else if score >= 2 {
        RiskLevel::Medium
    } else {
        RiskLevel::Low
    };

    (level, reasons)
}

fn load_etc_services() -> HashMap<(u16, String), String> {
    let mut map = HashMap::new();
    let Ok(content) = fs::read_to_string("/etc/services") else {
        return map;
    };
    for line in content.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let mut parts = line.split_whitespace();
        let Some(name) = parts.next() else { continue };
        let Some(port_proto) = parts.next() else {
            continue;
        };
        let Some((port_str, proto)) = port_proto.split_once('/') else {
            continue;
        };
        if let Ok(port) = port_str.parse::<u16>() {
            map.entry((port, proto.to_lowercase()))
                .or_insert_with(|| name.to_string());
        }
    }
    map
}

fn apply_so_mark(fd: libc::c_int) {
    let mark: libc::c_uint = WATCHDOG_SO_MARK;
    unsafe {
        libc::setsockopt(
            fd,
            libc::SOL_SOCKET,
            libc::SO_MARK,
            &mark as *const _ as *const libc::c_void,
            std::mem::size_of::<libc::c_uint>() as libc::socklen_t,
        );
    }
}

/// Fetch GeoIP/ASN/ISP metadata using a raw TCP socket tagged with `SO_MARK = WATCHDOG_SO_MARK`.
/// Note: ip-api.com IPv4 endpoint (208.95.112.1) or DNS-resolved with short timeout.
fn fetch_geoip_marked(ip: &str) -> Option<GeoInfo> {
    // Use ip-api.com HTTP JSON API over a marked non-intercepted socket
    let addr: SocketAddr = "208.95.112.1:80".parse().ok()?;
    let sock = connect_tcp_marked(addr, Duration::from_millis(900))?;
    let mut stream = sock;
    let _ = stream.set_read_timeout(Some(Duration::from_millis(900)));
    let _ = stream.set_write_timeout(Some(Duration::from_millis(600)));

    let req = format!(
        "GET /json/{ip}?fields=status,country,countryCode,city,isp,org,as HTTP/1.1\r\nHost: ip-api.com\r\nUser-Agent: WatchDog-Firewall/0.1\r\nConnection: close\r\n\r\n"
    );
    stream.write_all(req.as_bytes()).ok()?;

    let mut resp = Vec::with_capacity(1024);
    let _ = stream.read_to_end(&mut resp);
    let text = String::from_utf8_lossy(&resp);
    let (_, body) = text.split_once("\r\n\r\n")?;
    let json_start = body.find('{')?;
    let json_end = body.rfind('}')?;
    let val: serde_json::Value = serde_json::from_str(&body[json_start..=json_end]).ok()?;
    if val.get("status")?.as_str()? != "success" {
        return None;
    }

    let opt_str = |k: &str| {
        val.get(k)
            .and_then(|v| v.as_str())
            .filter(|s| !s.is_empty())
            .map(|s| s.to_string())
    };

    Some(GeoInfo {
        ip: ip.to_string(),
        is_private: false,
        network_scope: "Public Internet".to_string(),
        country: opt_str("country"),
        country_code: opt_str("countryCode"),
        city: opt_str("city"),
        isp: opt_str("isp"),
        org: opt_str("org"),
        asn: opt_str("as"),
    })
}

fn connect_tcp_marked(addr: SocketAddr, timeout: Duration) -> Option<TcpStream> {
    let domain = match addr {
        SocketAddr::V4(_) => libc::AF_INET,
        SocketAddr::V6(_) => libc::AF_INET6,
    };
    let fd = unsafe { libc::socket(domain, libc::SOCK_STREAM | libc::SOCK_NONBLOCK, 0) };
    if fd < 0 {
        return None;
    }
    apply_so_mark(fd);

    let rc = match addr {
        SocketAddr::V4(v4) => {
            let sa = libc::sockaddr_in {
                sin_family: libc::AF_INET as u16,
                sin_port: v4.port().to_be(),
                sin_addr: libc::in_addr {
                    s_addr: u32::from_ne_bytes(v4.ip().octets()),
                },
                sin_zero: [0; 8],
            };
            unsafe {
                libc::connect(
                    fd,
                    &sa as *const _ as *const libc::sockaddr,
                    std::mem::size_of::<libc::sockaddr_in>() as libc::socklen_t,
                )
            }
        }
        SocketAddr::V6(_) => {
            unsafe { libc::close(fd) };
            return None;
        }
    };

    if rc < 0 {
        let err = std::io::Error::last_os_error();
        if err.raw_os_error() != Some(libc::EINPROGRESS) {
            unsafe { libc::close(fd) };
            return None;
        }
        let mut pfd = libc::pollfd {
            fd,
            events: libc::POLLOUT,
            revents: 0,
        };
        let poll_rc = unsafe { libc::poll(&mut pfd, 1, timeout.as_millis() as libc::c_int) };
        if poll_rc <= 0 {
            unsafe { libc::close(fd) };
            return None;
        }
        let mut so_err: libc::c_int = 0;
        let mut len = std::mem::size_of::<libc::c_int>() as libc::socklen_t;
        unsafe {
            libc::getsockopt(
                fd,
                libc::SOL_SOCKET,
                libc::SO_ERROR,
                &mut so_err as *mut _ as *mut libc::c_void,
                &mut len,
            );
        }
        if so_err != 0 {
            unsafe { libc::close(fd) };
            return None;
        }
    }

    // Switch back to blocking mode
    unsafe {
        let flags = libc::fcntl(fd, libc::F_GETFL, 0);
        libc::fcntl(fd, libc::F_SETFL, flags & !libc::O_NONBLOCK);
    }

    use std::os::fd::FromRawFd;
    Some(unsafe { TcpStream::from_raw_fd(fd) })
}

/// Pure-Rust SO_MARK-exempt UDP DNS PTR query (avoids NFQUEUE recursion).
fn resolve_ptr_marked(ip: IpAddr) -> Option<String> {
    let qname = match ip {
        IpAddr::V4(v4) => {
            let o = v4.octets();
            format!("{}.{}.{}.{}.in-addr.arpa", o[3], o[2], o[1], o[0])
        }
        IpAddr::V6(v6) => {
            let mut s = String::new();
            for b in v6.octets().iter().rev() {
                use std::fmt::Write;
                let _ = write!(&mut s, "{:x}.{:x}.", b & 0x0f, b >> 4);
            }
            s.push_str("ip6.arpa");
            s
        }
    };

    let ns = first_system_nameserver().unwrap_or_else(|| IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)));
    let bind_addr = match ns {
        IpAddr::V4(_) => "0.0.0.0:0",
        IpAddr::V6(_) => "[::]:0",
    };

    let sock = UdpSocket::bind(bind_addr).ok()?;
    apply_so_mark(sock.as_raw_fd());
    sock.set_read_timeout(Some(Duration::from_millis(450))).ok()?;
    sock.set_write_timeout(Some(Duration::from_millis(300))).ok()?;

    let mut pkt = Vec::with_capacity(64);
    pkt.extend_from_slice(&[0x57, 0x44, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00]);
    for label in qname.split('.') {
        pkt.push(label.len() as u8);
        pkt.extend_from_slice(label.as_bytes());
    }
    pkt.push(0);
    pkt.extend_from_slice(&[0x00, 0x0C, 0x00, 0x01]); // QTYPE=PTR(12), QCLASS=IN(1)

    sock.send_to(&pkt, SocketAddr::new(ns, 53)).ok()?;

    let mut resp = [0u8; 512];
    let (n, _) = sock.recv_from(&mut resp).ok()?;
    parse_ptr_answer(&resp[..n])
}

fn first_system_nameserver() -> Option<IpAddr> {
    let text = fs::read_to_string("/etc/resolv.conf").ok()?;
    for line in text.lines() {
        let line = line.trim();
        if let Some(rest) = line.strip_prefix("nameserver") {
            if let Ok(ip) = rest.trim().parse::<IpAddr>() {
                return Some(ip);
            }
        }
    }
    None
}

fn parse_ptr_answer(msg: &[u8]) -> Option<String> {
    if msg.len() < 12 {
        return None;
    }
    let ancount = u16::from_be_bytes([msg[6], msg[7]]) as usize;
    let qdcount = u16::from_be_bytes([msg[4], msg[5]]) as usize;
    if ancount == 0 {
        return None;
    }

    let mut off = 12usize;
    for _ in 0..qdcount {
        let (_, next) = read_name(msg, off, 0)?;
        off = next + 4;
        if off > msg.len() {
            return None;
        }
    }

    for _ in 0..ancount {
        let (_, next) = read_name(msg, off, 0)?;
        off = next;
        if off + 10 > msg.len() {
            return None;
        }
        let rtype = u16::from_be_bytes([msg[off], msg[off + 1]]);
        let rdlen = u16::from_be_bytes([msg[off + 8], msg[off + 9]]) as usize;
        off += 10;
        if off + rdlen > msg.len() {
            return None;
        }
        if rtype == 12 {
            let (host, _) = read_name(msg, off, 0)?;
            if !host.is_empty() {
                return Some(host);
            }
        }
        off += rdlen;
    }
    None
}

fn read_name(msg: &[u8], mut off: usize, depth: u8) -> Option<(String, usize)> {
    if depth > 10 || off >= msg.len() {
        return None;
    }
    let mut labels = Vec::new();
    let jumped = false;
    let mut end_off = off;
    for _ in 0..128 {
        if off >= msg.len() {
            return None;
        }
        let len = msg[off];
        if len == 0 {
            if !jumped {
                end_off = off + 1;
            }
            break;
        }
        if (len & 0xC0) == 0xC0 {
            if off + 1 >= msg.len() {
                return None;
            }
            let ptr = (((len & 0x3F) as usize) << 8) | (msg[off + 1] as usize);
            if !jumped {
                end_off = off + 2;
            }
            let (rest, _) = read_name(msg, ptr, depth + 1)?;
            if !rest.is_empty() {
                labels.push(rest);
            }
            break;
        }
        let l = len as usize;
        off += 1;
        if off + l > msg.len() {
            return None;
        }
        labels.push(std::str::from_utf8(&msg[off..off + l]).ok()?.to_lowercase());
        off += l;
        if !jumped {
            end_off = off;
        }
    }
    Some((labels.join("."), end_off))
}
