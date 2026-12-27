//! Zero-copy first-packet protocol & domain sniffer (DNS, TLS SNI, HTTP Host, QUIC Initial).

use crate::rules::srs::normalize_domain;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SniffedProtocol {
    Dns,
    Tls,
    Http,
    Quic,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SniffResult {
    pub protocol: SniffedProtocol,
    pub domain: Option<String>,
}

/// Sniff an L3 IPv4 or IPv6 packet payload without modifying or copying the stream.
pub fn sniff_ip_packet(ip_packet: &[u8]) -> Option<SniffResult> {
    if ip_packet.is_empty() {
        return None;
    }
    let version = ip_packet[0] >> 4;
    let (proto, l4) = match version {
        4 => {
            if ip_packet.len() < 20 {
                return None;
            }
            let ihl = ((ip_packet[0] & 0x0f) as usize) * 4;
            if ihl < 20 || ip_packet.len() < ihl {
                return None;
            }
            (ip_packet[9], &ip_packet[ihl..])
        }
        6 => {
            if ip_packet.len() < 40 {
                return None;
            }
            (ip_packet[6], &ip_packet[40..])
        }
        _ => return None,
    };

    match proto {
        // TCP
        6 => {
            if l4.len() < 20 {
                return None;
            }
            let dst_port = u16::from_be_bytes([l4[2], l4[3]]);
            let data_off = ((l4[12] >> 4) as usize) * 4;
            if data_off < 20 || l4.len() <= data_off {
                return None;
            }
            let payload = &l4[data_off..];
            if dst_port == 53 && payload.len() >= 14 {
                return Some(SniffResult {
                    protocol: SniffedProtocol::Dns,
                    domain: None,
                });
            }
            if let Some(sni) = sniff_tls_client_hello(payload) {
                return Some(SniffResult {
                    protocol: SniffedProtocol::Tls,
                    domain: Some(sni),
                });
            }
            if let Some(host) = sniff_http_host(payload) {
                return Some(SniffResult {
                    protocol: SniffedProtocol::Http,
                    domain: Some(host),
                });
            }
            None
        }
        // UDP
        17 => {
            if l4.len() < 8 {
                return None;
            }
            let dst_port = u16::from_be_bytes([l4[2], l4[3]]);
            let payload = &l4[8..];
            if dst_port == 53 && payload.len() >= 12 {
                return Some(SniffResult {
                    protocol: SniffedProtocol::Dns,
                    domain: None,
                });
            }
            if is_quic_initial(payload) {
                return Some(SniffResult {
                    protocol: SniffedProtocol::Quic,
                    domain: None,
                });
            }
            None
        }
        _ => None,
    }
}

/// Parse TLS ClientHello record to extract the SNI hostname (extension 0x0000).
pub fn sniff_tls_client_hello(data: &[u8]) -> Option<String> {
    if data.len() < 43 || data[0] != 0x16 || data[1] != 0x03 {
        return None;
    }
    let rec_len = u16::from_be_bytes([data[3], data[4]]) as usize;
    let body = data.get(5..5 + rec_len.min(data.len().saturating_sub(5)))?;
    // HandshakeType::ClientHello = 0x01
    if body.first().copied()? != 0x01 || body.len() < 38 {
        return None;
    }
    let mut pos = 4 + 2 + 32; // hdr(4) + legacy_version(2) + random(32)
    let sid_len = *body.get(pos)? as usize;
    pos += 1 + sid_len;
    let cs_len = u16::from_be_bytes([*body.get(pos)?, *body.get(pos + 1)?]) as usize;
    pos += 2 + cs_len;
    let comp_len = *body.get(pos)? as usize;
    pos += 1 + comp_len;
    let ext_len = u16::from_be_bytes([*body.get(pos)?, *body.get(pos + 1)?]) as usize;
    pos += 2;
    let ext_end = (pos + ext_len).min(body.len());

    while pos + 4 <= ext_end {
        let ext_type = u16::from_be_bytes([body[pos], body[pos + 1]]);
        let len = u16::from_be_bytes([body[pos + 2], body[pos + 3]]) as usize;
        pos += 4;
        if pos + len > ext_end {
            break;
        }
        if ext_type == 0x0000 && len >= 5 {
            let list_len = u16::from_be_bytes([body[pos], body[pos + 1]]) as usize;
            let mut p = pos + 2;
            let end = (p + list_len).min(pos + len);
            while p + 3 <= end {
                let name_type = body[p];
                let name_len = u16::from_be_bytes([body[p + 1], body[p + 2]]) as usize;
                p += 3;
                if name_type == 0x00 && p + name_len <= end {
                    let s = std::str::from_utf8(&body[p..p + name_len]).ok()?;
                    return Some(normalize_domain(s));
                }
                p += name_len;
            }
        }
        pos += len;
    }
    None
}

/// Extract HTTP/1.x `Host:` header from cleartext HTTP request payload.
pub fn sniff_http_host(data: &[u8]) -> Option<String> {
    let prefixes: &[&[u8]] = &[
        b"GET ",
        b"POST ",
        b"PUT ",
        b"DELETE ",
        b"HEAD ",
        b"OPTIONS ",
        b"PATCH ",
        b"CONNECT ",
    ];
    if !prefixes.iter().any(|p| data.starts_with(p)) {
        return None;
    }
    let text = std::str::from_utf8(&data[..data.len().min(2048)]).ok()?;
    for line in text.lines().skip(1) {
        if line.is_empty() {
            break;
        }
        if let Some((k, v)) = line.split_once(':') {
            if k.eq_ignore_ascii_case("host") {
                let raw = v.trim();
                let host = if raw.starts_with('[') {
                    raw.split(']').next().unwrap_or(raw).trim_start_matches('[')
                } else {
                    raw.split(':').next().unwrap_or(raw)
                };
                if !host.is_empty() {
                    return Some(normalize_domain(host));
                }
            }
        }
    }
    None
}

fn is_quic_initial(payload: &[u8]) -> bool {
    if payload.len() < 1200 {
        return false;
    }
    let first = payload[0];
    // Long header (0x80) + fixed bit (0x40) + Initial packet type (v1: 0x00, v2: 0x10)
    if (first & 0xC0) != 0xC0 {
        return false;
    }
    let version = u32::from_be_bytes([payload[1], payload[2], payload[3], payload[4]]);
    version == 0x0000_0001 || version == 0x6b33_43cf
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sniffs_http_host_and_tls_sni() {
        let http = b"GET / HTTP/1.1\r\nHost: API.OpenAI.com:80\r\nUser-Agent: test\r\n\r\n";
        assert_eq!(sniff_http_host(http).as_deref(), Some("api.openai.com"));

        // Minimal valid TLS 1.2/1.3 ClientHello with SNI "www.youtube.com"
        let host = b"www.youtube.com";
        let mut sni_ext = Vec::new();
        sni_ext.extend_from_slice(&0x0000u16.to_be_bytes());
        sni_ext.extend_from_slice(&((host.len() + 5) as u16).to_be_bytes());
        sni_ext.extend_from_slice(&((host.len() + 3) as u16).to_be_bytes());
        sni_ext.push(0x00);
        sni_ext.extend_from_slice(&(host.len() as u16).to_be_bytes());
        sni_ext.extend_from_slice(host);

        let mut ch = Vec::new();
        ch.extend_from_slice(&[0x03, 0x03]); // legacy_version
        ch.extend_from_slice(&[0u8; 32]); // random
        ch.push(0); // session_id len
        ch.extend_from_slice(&2u16.to_be_bytes()); // cipher suites len
        ch.extend_from_slice(&[0x13, 0x01]); // TLS_AES_128_GCM_SHA256
        ch.push(1);
        ch.push(0); // compression null
        ch.extend_from_slice(&(sni_ext.len() as u16).to_be_bytes());
        ch.extend_from_slice(&sni_ext);

        let mut hs = Vec::new();
        hs.push(0x01); // ClientHello
        let len = ch.len() as u32;
        hs.extend_from_slice(&[(len >> 16) as u8, (len >> 8) as u8, len as u8]);
        hs.extend_from_slice(&ch);

        let mut rec = Vec::new();
        rec.extend_from_slice(&[0x16, 0x03, 0x01]);
        rec.extend_from_slice(&(hs.len() as u16).to_be_bytes());
        rec.extend_from_slice(&hs);

        assert_eq!(
            sniff_tls_client_hello(&rec).as_deref(),
            Some("www.youtube.com")
        );
    }
}
