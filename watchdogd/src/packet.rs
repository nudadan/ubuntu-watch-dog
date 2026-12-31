use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::RwLock;
use std::time::{Duration, Instant};

use crate::models::Protocol;

#[derive(Debug, Clone)]
pub struct ParsedPacket {
    pub ip_version: u8,
    pub protocol: Protocol,
    pub src_ip: IpAddr,
    pub dst_ip: IpAddr,
    pub src_port: u16,
    pub dst_port: u16,
    pub tcp_flags: Option<u8>,
    pub payload_offset: usize,
    pub total_len: usize,
}

impl ParsedPacket {
    pub fn parse(data: &[u8]) -> Option<Self> {
        if data.is_empty() {
            return None;
        }
        let version = data[0] >> 4;
        match version {
            4 => Self::parse_ipv4(data),
            6 => Self::parse_ipv6(data),
            _ => None,
        }
    }

    fn parse_ipv4(data: &[u8]) -> Option<Self> {
        if data.len() < 20 {
            return None;
        }
        let ihl = ((data[0] & 0x0f) as usize) * 4;
        if ihl < 20 || data.len() < ihl {
            return None;
        }
        let proto_num = data[9];
        let src_ip = IpAddr::V4(Ipv4Addr::new(data[12], data[13], data[14], data[15]));
        let dst_ip = IpAddr::V4(Ipv4Addr::new(data[16], data[17], data[18], data[19]));

        Self::parse_l4(4, proto_num, src_ip, dst_ip, data, ihl)
    }

    fn parse_ipv6(data: &[u8]) -> Option<Self> {
        if data.len() < 40 {
            return None;
        }
        let mut next_header = data[6];
        let mut src_bytes = [0u8; 16];
        let mut dst_bytes = [0u8; 16];
        src_bytes.copy_from_slice(&data[8..24]);
        dst_bytes.copy_from_slice(&data[24..40]);
        let src_ip = IpAddr::V6(Ipv6Addr::from(src_bytes));
        let dst_ip = IpAddr::V6(Ipv6Addr::from(dst_bytes));

        // Walk IPv6 extension headers if present
        let mut offset = 40usize;
        for _ in 0..8 {
            match next_header {
                // Hop-by-Hop (0), Routing (43), Destination Options (60)
                0 | 43 | 60 => {
                    if data.len() < offset + 2 {
                        break;
                    }
                    let nh = data[offset];
                    let ext_len = (data[offset + 1] as usize + 1) * 8;
                    if data.len() < offset + ext_len {
                        break;
                    }
                    next_header = nh;
                    offset += ext_len;
                }
                // Fragment header (44)
                44 => {
                    if data.len() < offset + 8 {
                        break;
                    }
                    next_header = data[offset];
                    offset += 8;
                }
                _ => break,
            }
        }

        Self::parse_l4(6, next_header, src_ip, dst_ip, data, offset)
    }

    fn parse_l4(
        ip_version: u8,
        proto_num: u8,
        src_ip: IpAddr,
        dst_ip: IpAddr,
        data: &[u8],
        l4_offset: usize,
    ) -> Option<Self> {
        let protocol = Protocol::from_ip_proto(proto_num);
        let l4 = data.get(l4_offset..).unwrap_or(&[]);

        let (src_port, dst_port, tcp_flags, payload_offset) = match protocol {
            Protocol::Tcp => {
                if l4.len() < 20 {
                    (0, 0, None, data.len())
                } else {
                    let sp = u16::from_be_bytes([l4[0], l4[1]]);
                    let dp = u16::from_be_bytes([l4[2], l4[3]]);
                    let data_off = ((l4[12] >> 4) as usize) * 4;
                    let flags = l4[13];
                    let p_off = (l4_offset + data_off.max(20)).min(data.len());
                    (sp, dp, Some(flags), p_off)
                }
            }
            Protocol::Udp => {
                if l4.len() < 8 {
                    (0, 0, None, data.len())
                } else {
                    let sp = u16::from_be_bytes([l4[0], l4[1]]);
                    let dp = u16::from_be_bytes([l4[2], l4[3]]);
                    let p_off = (l4_offset + 8).min(data.len());
                    (sp, dp, None, p_off)
                }
            }
            _ => (0, 0, None, l4_offset.min(data.len())),
        };

        Some(ParsedPacket {
            ip_version,
            protocol,
            src_ip,
            dst_ip,
            src_port,
            dst_port,
            tcp_flags,
            payload_offset,
            total_len: data.len(),
        })
    }

    pub fn l4_payload<'a>(&self, data: &'a [u8]) -> &'a [u8] {
        data.get(self.payload_offset..).unwrap_or(&[])
    }
}

/// Extract Server Name Indication (SNI) from a TLS ClientHello record.
pub fn extract_tls_sni(payload: &[u8]) -> Option<String> {
    // TLS record header: 5 bytes
    // byte 0 = 0x16 (Handshake)
    // bytes 1..3 = TLS version (0x03 0x00..0x04)
    // bytes 3..5 = record length
    if payload.len() < 43 || payload[0] != 0x16 || payload[1] != 0x03 {
        return None;
    }
    let record_len = u16::from_be_bytes([payload[3], payload[4]]) as usize;
    let handshake = payload.get(5..(5 + record_len).min(payload.len()))?;
    // Handshake type 0x01 = ClientHello
    if handshake.len() < 38 || handshake[0] != 0x01 {
        return None;
    }
    let mut pos = 4; // type(1) + length(3)
    pos += 2; // client_version
    pos += 32; // random

    // Session ID
    if pos >= handshake.len() {
        return None;
    }
    let sid_len = handshake[pos] as usize;
    pos += 1 + sid_len;

    // Cipher suites
    if pos + 2 > handshake.len() {
        return None;
    }
    let cs_len = u16::from_be_bytes([handshake[pos], handshake[pos + 1]]) as usize;
    pos += 2 + cs_len;

    // Compression methods
    if pos >= handshake.len() {
        return None;
    }
    let comp_len = handshake[pos] as usize;
    pos += 1 + comp_len;

    // Extensions length
    if pos + 2 > handshake.len() {
        return None;
    }
    let ext_total_len = u16::from_be_bytes([handshake[pos], handshake[pos + 1]]) as usize;
    pos += 2;
    let ext_end = (pos + ext_total_len).min(handshake.len());

    while pos + 4 <= ext_end {
        let ext_type = u16::from_be_bytes([handshake[pos], handshake[pos + 1]]);
        let ext_len = u16::from_be_bytes([handshake[pos + 2], handshake[pos + 3]]) as usize;
        pos += 4;
        if pos + ext_len > ext_end {
            break;
        }
        // Extension type 0x0000 = server_name
        if ext_type == 0x0000 && ext_len >= 5 {
            let list_len = u16::from_be_bytes([handshake[pos], handshake[pos + 1]]) as usize;
            let mut p = pos + 2;
            let list_end = (p + list_len).min(pos + ext_len);
            while p + 3 <= list_end {
                let name_type = handshake[p];
                let name_len = u16::from_be_bytes([handshake[p + 1], handshake[p + 2]]) as usize;
                p += 3;
                if name_type == 0 && p + name_len <= list_end {
                    let sni = std::str::from_utf8(&handshake[p..p + name_len]).ok()?;
                    if !sni.is_empty() {
                        return Some(sni.to_lowercase());
                    }
                }
                p += name_len;
            }
        }
        pos += ext_len;
    }
    None
}

/// DNS answer mapping extracted from passive UDP/53 response inspection.
#[derive(Debug, Clone)]
pub struct DnsAnswerMapping {
    pub ip: IpAddr,
    pub domain: String,
    pub ttl_secs: u32,
}

/// Parse a DNS response packet (RFC 1035) and return `(IP, domain, ttl)` pairs.
/// Handles CNAME chains and DNS label compression pointers safely.
pub fn parse_dns_response(payload: &[u8]) -> Vec<DnsAnswerMapping> {
    let mut results = Vec::new();
    if payload.len() < 12 {
        return results;
    }
    let flags = u16::from_be_bytes([payload[2], payload[3]]);
    let is_response = (flags & 0x8000) != 0;
    let rcode = flags & 0x000f;
    if !is_response || rcode != 0 {
        return results;
    }

    let qdcount = u16::from_be_bytes([payload[4], payload[5]]) as usize;
    let ancount = u16::from_be_bytes([payload[6], payload[7]]) as usize;
    if ancount == 0 {
        return results;
    }

    let mut offset = 12usize;
    let mut queried_domain: Option<String> = None;

    for i in 0..qdcount {
        let Some((name, next_off)) = read_dns_name(payload, offset, 0) else {
            return results;
        };
        if i == 0 && !name.is_empty() {
            queried_domain = Some(name);
        }
        offset = next_off + 4; // QTYPE (2) + QCLASS (2)
        if offset > payload.len() {
            return results;
        }
    }

    let mut cnames: HashMap<String, String> = HashMap::new();
    let mut raw_ips: Vec<(String, IpAddr, u32)> = Vec::new();

    for _ in 0..ancount {
        let Some((rr_name, next_off)) = read_dns_name(payload, offset, 0) else {
            break;
        };
        offset = next_off;
        if offset + 10 > payload.len() {
            break;
        }
        let rtype = u16::from_be_bytes([payload[offset], payload[offset + 1]]);
        let _rclass = u16::from_be_bytes([payload[offset + 2], payload[offset + 3]]);
        let ttl = u32::from_be_bytes([
            payload[offset + 4],
            payload[offset + 5],
            payload[offset + 6],
            payload[offset + 7],
        ]);
        let rdlength = u16::from_be_bytes([payload[offset + 8], payload[offset + 9]]) as usize;
        offset += 10;
        if offset + rdlength > payload.len() {
            break;
        }
        let rdata_start = offset;
        offset += rdlength;

        match rtype {
            // A record (IPv4)
            1 if rdlength == 4 => {
                let ip = IpAddr::V4(Ipv4Addr::new(
                    payload[rdata_start],
                    payload[rdata_start + 1],
                    payload[rdata_start + 2],
                    payload[rdata_start + 3],
                ));
                raw_ips.push((rr_name.to_lowercase(), ip, ttl));
            }
            // AAAA record (IPv6)
            28 if rdlength == 16 => {
                let mut b = [0u8; 16];
                b.copy_from_slice(&payload[rdata_start..rdata_start + 16]);
                let ip = IpAddr::V6(Ipv6Addr::from(b));
                raw_ips.push((rr_name.to_lowercase(), ip, ttl));
            }
            // CNAME record
            5 => {
                if let Some((target, _)) = read_dns_name(payload, rdata_start, 0) {
                    cnames.insert(target.to_lowercase(), rr_name.to_lowercase());
                }
            }
            _ => {}
        }
    }

    for (owner, ip, ttl) in raw_ips {
        // Walk reverse CNAME chain to find the original queried domain
        let mut best_name = owner.clone();
        for _ in 0..8 {
            if let Some(parent) = cnames.get(&best_name) {
                best_name = parent.clone();
            } else {
                break;
            }
        }
        // Prefer the queried domain if this answer relates to it
        let final_domain = if let Some(ref qd) = queried_domain {
            if best_name == *qd || cnames.values().any(|v| v == qd) {
                qd.clone()
            } else {
                best_name
            }
        } else {
            best_name
        };

        if !final_domain.is_empty() {
            results.push(DnsAnswerMapping {
                ip,
                domain: final_domain,
                ttl_secs: ttl,
            });
        }
    }

    results
}

fn read_dns_name(msg: &[u8], mut offset: usize, depth: u8) -> Option<(String, usize)> {
    if depth > 12 || offset >= msg.len() {
        return None;
    }
    let mut labels = Vec::new();
    let jumped = false;
    let mut end_offset = offset;
    let mut steps = 0usize;

    loop {
        steps += 1;
        if steps > 128 || offset >= msg.len() {
            return None;
        }
        let len = msg[offset];
        if len == 0 {
            if !jumped {
                end_offset = offset + 1;
            }
            break;
        }
        if (len & 0xC0) == 0xC0 {
            if offset + 1 >= msg.len() {
                return None;
            }
            let ptr = (((len & 0x3F) as usize) << 8) | (msg[offset + 1] as usize);
            if !jumped {
                end_offset = offset + 2;
            }
            if ptr >= msg.len() {
                return None;
            }
            let (suffix, _) = read_dns_name(msg, ptr, depth + 1)?;
            if !suffix.is_empty() {
                labels.push(suffix);
            }
            break;
        }
        let label_len = len as usize;
        offset += 1;
        if offset + label_len > msg.len() {
            return None;
        }
        let label = std::str::from_utf8(&msg[offset..offset + label_len]).ok()?;
        labels.push(label.to_lowercase());
        offset += label_len;
        if !jumped {
            end_offset = offset;
        }
    }

    Some((labels.join("."), end_offset))
}

#[derive(Debug, Clone)]
struct DnsCacheEntry {
    domain: String,
    expires_at: Instant,
}

/// Thread-safe IP -> Domain cache populated passively by DNS responses.
pub struct DnsCache {
    entries: RwLock<HashMap<IpAddr, DnsCacheEntry>>,
    max_entries: usize,
}

impl DnsCache {
    pub fn new(max_entries: usize) -> Self {
        Self {
            entries: RwLock::new(HashMap::new()),
            max_entries,
        }
    }

    pub fn insert(&self, ip: IpAddr, domain: String, ttl_secs: u32) {
        let clamped_ttl = ttl_secs.clamp(120, 3600) as u64;
        let expires_at = Instant::now() + Duration::from_secs(clamped_ttl);
        if let Ok(mut map) = self.entries.write() {
            if map.len() >= self.max_entries {
                let now = Instant::now();
                map.retain(|_, v| v.expires_at > now);
                if map.len() >= self.max_entries {
                    // Evict arbitrary quarter if still full
                    let to_remove: Vec<IpAddr> =
                        map.keys().take(self.max_entries / 4).copied().collect();
                    for k in to_remove {
                        map.remove(&k);
                    }
                }
            }
            map.insert(ip, DnsCacheEntry { domain, expires_at });
        }
    }

    pub fn lookup(&self, ip: &IpAddr) -> Option<String> {
        let now = Instant::now();
        if let Ok(map) = self.entries.read() {
            if let Some(entry) = map.get(ip) {
                if entry.expires_at > now {
                    return Some(entry.domain.clone());
                }
            }
        }
        None
    }

    pub fn len(&self) -> usize {
        self.entries.read().map(|m| m.len()).unwrap_or(0)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_parse_ipv4_tcp() {
        // Minimal 20-byte IPv4 header + 20-byte TCP SYN header
        let mut pkt = vec![0u8; 40];
        pkt[0] = 0x45; // v4, IHL=5
        pkt[9] = 6; // TCP
        pkt[12..16].copy_from_slice(&[192, 168, 1, 10]);
        pkt[16..20].copy_from_slice(&[1, 1, 1, 1]);
        // TCP src port 54321, dst port 443
        pkt[20..22].copy_from_slice(&54321u16.to_be_bytes());
        pkt[22..24].copy_from_slice(&443u16.to_be_bytes());
        pkt[32] = 0x50; // data offset = 5 (20 bytes)
        pkt[33] = 0x02; // SYN

        let parsed = ParsedPacket::parse(&pkt).expect("should parse IPv4 TCP");
        assert_eq!(parsed.ip_version, 4);
        assert_eq!(parsed.protocol, Protocol::Tcp);
        assert_eq!(parsed.src_ip.to_string(), "192.168.1.10");
        assert_eq!(parsed.dst_ip.to_string(), "1.1.1.1");
        assert_eq!(parsed.src_port, 54321);
        assert_eq!(parsed.dst_port, 443);
        assert_eq!(parsed.tcp_flags, Some(0x02));
    }

    #[test]
    fn test_parse_dns_response_a_record() {
        // Crafted DNS response: example.com -> 93.184.216.34
        let mut msg = Vec::new();
        // Header: ID=0x1234, Flags=0x8180 (response, no error), QD=1, AN=1, NS=0, AR=0
        msg.extend_from_slice(&[0x12, 0x34, 0x81, 0x80, 0x00, 0x01, 0x00, 0x01, 0, 0, 0, 0]);
        // Question: 7example3com0, QTYPE=A(1), QCLASS=IN(1)
        msg.extend_from_slice(&[
            7, b'e', b'x', b'a', b'm', b'p', b'l', b'e', 3, b'c', b'o', b'm', 0, 0, 1, 0, 1,
        ]);
        // Answer: ptr to offset 12 (0xC00C), TYPE=A(1), CLASS=IN(1), TTL=300, RDLEN=4, IP
        msg.extend_from_slice(&[
            0xC0, 0x0C, 0, 1, 0, 1, 0, 0, 1, 44, 0, 4, 93, 184, 216, 34,
        ]);

        let answers = parse_dns_response(&msg);
        assert_eq!(answers.len(), 1);
        assert_eq!(answers[0].domain, "example.com");
        assert_eq!(answers[0].ip.to_string(), "93.184.216.34");
        assert_eq!(answers[0].ttl_secs, 300);
    }

    #[test]
    fn test_extract_tls_sni() {
        let host = b"api.github.com";
        let mut sni_ext = Vec::new();
        let list_len = (1 + 2 + host.len()) as u16;
        sni_ext.extend_from_slice(&0u16.to_be_bytes()); // ext type SNI
        sni_ext.extend_from_slice(&(2 + list_len).to_be_bytes());
        sni_ext.extend_from_slice(&list_len.to_be_bytes());
        sni_ext.push(0); // host_name
        sni_ext.extend_from_slice(&(host.len() as u16).to_be_bytes());
        sni_ext.extend_from_slice(host);

        let mut ch_body = Vec::new();
        ch_body.extend_from_slice(&[0x03, 0x03]); // TLS 1.2
        ch_body.extend_from_slice(&[0u8; 32]); // random
        ch_body.push(0); // session_id len
        ch_body.extend_from_slice(&[0x00, 0x02, 0x13, 0x01]); // cipher suites
        ch_body.extend_from_slice(&[0x01, 0x00]); // compression
        ch_body.extend_from_slice(&(sni_ext.len() as u16).to_be_bytes());
        ch_body.extend_from_slice(&sni_ext);

        let mut hs = Vec::new();
        hs.push(0x01); // ClientHello
        let hs_len = ch_body.len();
        hs.push(((hs_len >> 16) & 0xff) as u8);
        hs.push(((hs_len >> 8) & 0xff) as u8);
        hs.push((hs_len & 0xff) as u8);
        hs.extend_from_slice(&ch_body);

        let mut record = vec![0x16, 0x03, 0x01];
        record.extend_from_slice(&(hs.len() as u16).to_be_bytes());
        record.extend_from_slice(&hs);

        assert_eq!(extract_tls_sni(&record).as_deref(), Some("api.github.com"));
    }
}
