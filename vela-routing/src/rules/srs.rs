//! Native sing-box `.srs` (v1/v2/v3) binary rule-set parser and plain-text rule-set loaders.

use std::io::Read;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use anyhow::{Context, bail};
use cidr::IpCidr;
use flate2::read::ZlibDecoder;
use sha2::{Digest, Sha256};

use crate::model::{RuleSetFormat, hex_encode};

#[derive(Clone, Debug, Default)]
pub struct RuleSetData {
    pub domains: Vec<String>,
    pub domain_suffixes: Vec<String>,
    pub domain_keywords: Vec<String>,
    pub domain_regexes: Vec<String>,
    pub ip_cidrs: Vec<IpCidr>,
    pub ports: Vec<u16>,
    pub port_ranges: Vec<(u16, u16)>,
}

impl RuleSetData {
    pub fn parse_by_format(format: RuleSetFormat, payload: &[u8]) -> anyhow::Result<Self> {
        match format {
            RuleSetFormat::SrsBinary => parse_srs_binary(payload),
            RuleSetFormat::PlainDomain => Ok(parse_plain_domain_ruleset(
                std::str::from_utf8(payload).context("plain domain ruleset is not valid UTF-8")?,
            )),
            RuleSetFormat::PlainIpCidr => Ok(parse_plain_cidr_ruleset(
                std::str::from_utf8(payload).context("plain cidr ruleset is not valid UTF-8")?,
            )),
        }
    }

    pub fn merge_from(&mut self, other: Self) {
        self.domains.extend(other.domains);
        self.domain_suffixes.extend(other.domain_suffixes);
        self.domain_keywords.extend(other.domain_keywords);
        self.domain_regexes.extend(other.domain_regexes);
        self.ip_cidrs.extend(other.ip_cidrs);
        self.ports.extend(other.ports);
        self.port_ranges.extend(other.port_ranges);
    }
}

pub fn verify_sha256(payload: &[u8], expected_hex: &str) -> bool {
    let actual = hex_encode(&Sha256::digest(payload));
    actual.eq_ignore_ascii_case(expected_hex.trim())
}

pub fn parse_plain_domain_ruleset(text: &str) -> RuleSetData {
    let mut data = RuleSetData::default();
    for raw in text.lines() {
        let line = raw.split('#').next().unwrap_or("").trim();
        if line.is_empty() {
            continue;
        }
        if let Some(exact) = line.strip_prefix("full:") {
            data.domains.push(normalize_domain(exact));
        } else if let Some(kw) = line.strip_prefix("keyword:") {
            data.domain_keywords.push(kw.trim().to_ascii_lowercase());
        } else if let Some(re) = line.strip_prefix("regexp:") {
            data.domain_regexes.push(re.trim().to_owned());
        } else if let Some(suffix) = line
            .strip_prefix("domain:")
            .or_else(|| line.strip_prefix("+."))
            .or_else(|| line.strip_prefix('.'))
        {
            data.domain_suffixes.push(normalize_domain(suffix));
        } else {
            data.domain_suffixes.push(normalize_domain(line));
        }
    }
    data
}

pub fn parse_plain_cidr_ruleset(text: &str) -> RuleSetData {
    let mut data = RuleSetData::default();
    for raw in text.lines() {
        let line = raw.split('#').next().unwrap_or("").trim();
        if line.is_empty() {
            continue;
        }
        if let Ok(cidr) = line.parse::<IpCidr>() {
            data.ip_cidrs.push(cidr);
        } else if let Ok(ip) = line.parse::<IpAddr>() {
            data.ip_cidrs.push(IpCidr::new_host(ip));
        }
    }
    data
}

pub fn normalize_domain(raw: &str) -> String {
    raw.trim().trim_end_matches('.').to_ascii_lowercase()
}

/// Parse sing-box binary `.srs` rule-set (magic `SRS`, version 1..=3, zlib compressed payload).
pub fn parse_srs_binary(bytes: &[u8]) -> anyhow::Result<RuleSetData> {
    if bytes.len() < 4 || &bytes[0..3] != b"SRS" {
        bail!("invalid .srs magic header");
    }
    let version = bytes[3];
    if version == 0 || version > 3 {
        bail!("unsupported .srs version: {version}");
    }

    let mut decoder = ZlibDecoder::new(&bytes[4..]);
    let mut decompressed = Vec::new();
    decoder
        .read_to_end(&mut decompressed)
        .context("failed to inflate .srs zlib payload")?;

    let mut cur = Cursor::new(&decompressed);
    let rule_count = cur.read_uvarint()? as usize;
    let mut out = RuleSetData::default();
    for _ in 0..rule_count {
        read_srs_rule(&mut cur, &mut out)?;
    }
    Ok(out)
}

fn read_srs_rule(cur: &mut Cursor<'_>, out: &mut RuleSetData) -> anyhow::Result<()> {
    let mode = cur.read_u8()?;
    match mode {
        // Default rule (0x00)
        0x00 => {
            loop {
                let item_type = cur.read_u8()?;
                match item_type {
                    0xFF => break, // end of rule
                    0x00 | 0x01 => {
                        // query_type (u16 list) / network (string list) — skip cleanly
                        if item_type == 0x00 {
                            let n = cur.read_uvarint()? as usize;
                            for _ in 0..n {
                                let _ = cur.read_u16_be()?;
                            }
                        } else {
                            let _ = cur.read_string_list()?;
                        }
                    }
                    0x02 => {
                        for d in cur.read_string_list()? {
                            out.domains.push(normalize_domain(&d));
                        }
                    }
                    0x03 => {
                        for d in cur.read_string_list()? {
                            out.domain_suffixes.push(normalize_domain(&d));
                        }
                    }
                    0x04 => {
                        for kw in cur.read_string_list()? {
                            out.domain_keywords.push(kw.to_ascii_lowercase());
                        }
                    }
                    0x05 => {
                        out.domain_regexes.extend(cur.read_string_list()?);
                    }
                    0x06 => {
                        // ip_cidr stored as sing-box IP range pairs
                        let cidrs = read_srs_ip_set(cur)?;
                        out.ip_cidrs.extend(cidrs);
                    }
                    0x07 => {
                        // source_ip_cidr — consume without polluting dst cidrs
                        let _ = read_srs_ip_set(cur)?;
                    }
                    0x08 => {
                        let n = cur.read_uvarint()? as usize;
                        for _ in 0..n {
                            out.ports.push(cur.read_u16_be()?);
                        }
                    }
                    0x09 => {
                        let n = cur.read_uvarint()? as usize;
                        for _ in 0..n {
                            let start = cur.read_u16_be()?;
                            let end = cur.read_u16_be()?;
                            out.port_ranges.push((start, end));
                        }
                    }
                    0x0A | 0x0B | 0x0C | 0x0D => {
                        // source_port / source_port_range / process_name / process_path
                        if item_type == 0x0A {
                            let n = cur.read_uvarint()? as usize;
                            for _ in 0..n {
                                let _ = cur.read_u16_be()?;
                            }
                        } else if item_type == 0x0B {
                            let n = cur.read_uvarint()? as usize;
                            for _ in 0..n {
                                let _ = cur.read_u16_be()?;
                                let _ = cur.read_u16_be()?;
                            }
                        } else {
                            let _ = cur.read_string_list()?;
                        }
                    }
                    0x0E => {
                        // domain_matcher succinct trie (version 1): extract exact & suffix domains
                        read_srs_domain_matcher(cur, out)?;
                    }
                    0x0F => {
                        // invert flag (1 byte)
                        let _ = cur.read_u8()?;
                    }
                    other => {
                        bail!("unsupported .srs rule item type: 0x{other:02x}");
                    }
                }
            }
        }
        // Logical rule (0x01): mode byte + sub-rule count + invert flag
        0x01 => {
            let _logical_mode = cur.read_u8()?;
            let sub_count = cur.read_uvarint()? as usize;
            for _ in 0..sub_count {
                read_srs_rule(cur, out)?;
            }
            let _invert = cur.read_u8()?;
        }
        other => bail!("unsupported .srs rule mode: 0x{other:02x}"),
    }
    Ok(())
}

/// sing-box `netipx.IPSet` binary encoding: version(u8=1), range_count(u64 BE),
/// followed by pairs of (from_ip_bytes, to_ip_bytes) length-prefixed with uvarint (4 or 16 bytes).
fn read_srs_ip_set(cur: &mut Cursor<'_>) -> anyhow::Result<Vec<IpCidr>> {
    let ver = cur.read_u8()?;
    if ver != 1 {
        bail!("unsupported .srs IPSet version: {ver}");
    }
    let count = cur.read_u64_be()? as usize;
    let mut cidrs = Vec::with_capacity(count);
    for _ in 0..count {
        let from = cur.read_ip_bytes()?;
        let to = cur.read_ip_bytes()?;
        range_to_cidrs(from, to, &mut cidrs);
    }
    Ok(cidrs)
}

/// Read sing-box domain matcher binary format (version 1 succinct trie or plain domain list).
/// Supports standard sing-box `domain.Matcher` v1 wire format.
fn read_srs_domain_matcher(cur: &mut Cursor<'_>, out: &mut RuleSetData) -> anyhow::Result<()> {
    let ver = cur.read_u8()?;
    if ver != 1 {
        bail!("unsupported .srs domain matcher version: {ver}");
    }
    let leaves_count = cur.read_uvarint()? as usize;
    let mut leaves = Vec::with_capacity(leaves_count);
    for _ in 0..leaves_count {
        leaves.push(cur.read_u64_be()?);
    }
    let label_bitmaps_count = cur.read_uvarint()? as usize;
    let mut label_bitmaps = Vec::with_capacity(label_bitmaps_count);
    for _ in 0..label_bitmaps_count {
        label_bitmaps.push(cur.read_u64_be()?);
    }
    let labels_len = cur.read_uvarint()? as usize;
    let labels = cur.read_bytes(labels_len)?;

    // Decode reversed domain strings from succinct trie (sing-box `domain.Dump` algorithm).
    decode_succinct_domains(&leaves, &label_bitmaps, labels, out);
    Ok(())
}

fn decode_succinct_domains(
    leaves: &[u64],
    label_bitmaps: &[u64],
    labels: &[u8],
    out: &mut RuleSetData,
) {
    // Helper to read bit `i` from a Vec<u64> bitmap (LSB-first per 64-bit word).
    let get_bit = |bm: &[u64], idx: usize| -> bool {
        let word = idx / 64;
        let bit = idx % 64;
        bm.get(word).is_some_and(|w| (w >> bit) & 1 != 0)
    };
    let total_nodes = label_bitmaps.len() * 64;
    // Build children ranges per node via select0 on label_bitmaps.
    let mut child_starts = Vec::new();
    let mut pos = 0usize;
    let mut node_idx = 0usize;
    while pos < total_nodes && node_idx <= labels.len() {
        child_starts.push(pos);
        while pos < total_nodes && get_bit(label_bitmaps, pos) {
            pos += 1;
        }
        pos += 1; // skip terminating 0 bit
        node_idx += 1;
    }

    let mut stack: Vec<(usize, Vec<u8>)> = vec![(0, Vec::new())];
    while let Some((node, buf)) = stack.pop() {
        if get_bit(leaves, node) && !buf.is_empty() {
            let mut rev = buf.clone();
            rev.reverse();
            if let Ok(s) = std::str::from_utf8(&rev) {
                if let Some(suffix) = s.strip_prefix('.') {
                    out.domain_suffixes.push(normalize_domain(suffix));
                } else {
                    out.domains.push(normalize_domain(s));
                }
            }
        }
        if node + 1 >= child_starts.len() {
            continue;
        }
        let start_bm = child_starts[node];
        let end_bm = child_starts[node + 1].saturating_sub(1);
        for bm_pos in start_bm..end_bm {
            // Child node ID = rank1(bm_pos) + 1; label byte index = bm_pos - node (number of 1-bits before bm_pos).
            let child_label_idx = bm_pos - node;
            if child_label_idx >= labels.len() {
                break;
            }
            let ch = labels[child_label_idx];
            if ch == 0x01 {
                // Prefix/suffix marker in sing-box matcher: marks suffix match on current reversed buffer.
                let mut rev = buf.clone();
                rev.reverse();
                if let Ok(s) = std::str::from_utf8(&rev) {
                    out.domain_suffixes
                        .push(normalize_domain(s.trim_start_matches('.')));
                }
                continue;
            }
            let child_node = child_label_idx + 1;
            let mut next_buf = buf.clone();
            next_buf.push(ch);
            stack.push((child_node, next_buf));
        }
    }
}

fn range_to_cidrs(from: IpAddr, to: IpAddr, out: &mut Vec<IpCidr>) {
    match (from, to) {
        (IpAddr::V4(a), IpAddr::V4(b)) => {
            let mut start = u32::from(a);
            let end = u32::from(b);
            while start <= end {
                let trailing = start.trailing_zeros();
                let mut max_prefix = 32 - trailing;
                while max_prefix < 32 {
                    let size = 1u64 << (32 - max_prefix);
                    if (start as u64) + size - 1 <= end as u64 {
                        break;
                    }
                    max_prefix += 1;
                }
                if let Ok(c) = cidr::Ipv4Cidr::new(Ipv4Addr::from(start), max_prefix as u8) {
                    out.push(IpCidr::V4(c));
                }
                let step = 1u64 << (32 - max_prefix);
                let next = (start as u64) + step;
                if next > u32::MAX as u64 {
                    break;
                }
                start = next as u32;
            }
        }
        (IpAddr::V6(a), IpAddr::V6(b)) => {
            let mut start = u128::from(a);
            let end = u128::from(b);
            while start <= end {
                let trailing = start.trailing_zeros();
                let mut max_prefix = 128 - trailing;
                while max_prefix < 128 {
                    let host_bits = 128 - max_prefix;
                    let mask = if host_bits == 128 {
                        u128::MAX
                    } else {
                        (1u128 << host_bits) - 1
                    };
                    if let Some(last) = start.checked_add(mask) {
                        if last <= end {
                            break;
                        }
                    }
                    max_prefix += 1;
                }
                if let Ok(c) = cidr::Ipv6Cidr::new(Ipv6Addr::from(start), max_prefix as u8) {
                    out.push(IpCidr::V6(c));
                }
                let host_bits = 128 - max_prefix;
                if host_bits == 128 {
                    break;
                }
                let Some(next) = start.checked_add(1u128 << host_bits) else {
                    break;
                };
                start = next;
            }
        }
        _ => {}
    }
}

struct Cursor<'a> {
    buf: &'a [u8],
    pos: usize,
}

impl<'a> Cursor<'a> {
    fn new(buf: &'a [u8]) -> Self {
        Self { buf, pos: 0 }
    }

    fn read_u8(&mut self) -> anyhow::Result<u8> {
        let b = *self
            .buf
            .get(self.pos)
            .context("unexpected EOF reading u8")?;
        self.pos += 1;
        Ok(b)
    }

    fn read_u16_be(&mut self) -> anyhow::Result<u16> {
        let s = self.read_bytes(2)?;
        Ok(u16::from_be_bytes([s[0], s[1]]))
    }

    fn read_u64_be(&mut self) -> anyhow::Result<u64> {
        let s = self.read_bytes(8)?;
        Ok(u64::from_be_bytes([
            s[0], s[1], s[2], s[3], s[4], s[5], s[6], s[7],
        ]))
    }

    fn read_uvarint(&mut self) -> anyhow::Result<u64> {
        let mut x = 0u64;
        let mut shift = 0u32;
        for _ in 0..10 {
            let b = self.read_u8()?;
            if b < 0x80 {
                return Ok(x | ((b as u64) << shift));
            }
            x |= ((b & 0x7f) as u64) << shift;
            shift += 7;
        }
        bail!("uvarint overflow in .srs stream")
    }

    fn read_bytes(&mut self, len: usize) -> anyhow::Result<&'a [u8]> {
        let end = self.pos.checked_add(len).context("length overflow")?;
        if end > self.buf.len() {
            bail!("unexpected EOF reading {len} bytes");
        }
        let slice = &self.buf[self.pos..end];
        self.pos = end;
        Ok(slice)
    }

    fn read_string(&mut self) -> anyhow::Result<String> {
        let len = self.read_uvarint()? as usize;
        let bytes = self.read_bytes(len)?;
        Ok(std::str::from_utf8(bytes)
            .context("invalid UTF-8 string in .srs")?
            .to_owned())
    }

    fn read_string_list(&mut self) -> anyhow::Result<Vec<String>> {
        let count = self.read_uvarint()? as usize;
        let mut out = Vec::with_capacity(count);
        for _ in 0..count {
            out.push(self.read_string()?);
        }
        Ok(out)
    }

    fn read_ip_bytes(&mut self) -> anyhow::Result<IpAddr> {
        let len = self.read_uvarint()? as usize;
        let bytes = self.read_bytes(len)?;
        match bytes.len() {
            4 => Ok(IpAddr::V4(Ipv4Addr::new(
                bytes[0], bytes[1], bytes[2], bytes[3],
            ))),
            16 => {
                let mut arr = [0u8; 16];
                arr.copy_from_slice(bytes);
                Ok(IpAddr::V6(Ipv6Addr::from(arr)))
            }
            other => bail!("invalid IP byte length in .srs: {other}"),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use flate2::{Compression, write::ZlibEncoder};
    use std::io::Write;

    #[test]
    fn parses_plain_domain_and_cidr_rulesets() {
        let domains = parse_plain_domain_ruleset(
            "# comment\nfull:api.example.com\n+.google.com\nkeyword:openai\nbaidu.com\n",
        );
        assert_eq!(domains.domains, vec!["api.example.com"]);
        assert_eq!(domains.domain_suffixes, vec!["google.com", "baidu.com"]);
        assert_eq!(domains.domain_keywords, vec!["openai"]);

        let cidrs = parse_plain_cidr_ruleset("1.1.1.0/24\n2400:3200::/32\n8.8.8.8\n");
        assert_eq!(cidrs.ip_cidrs.len(), 3);
    }

    #[test]
    fn parses_valid_srs_v2_binary_payload_with_domains_and_ipset() {
        // Construct a valid SRS v2 payload: 1 default rule with domain_suffix + ip_cidr + port
        let mut raw = Vec::new();
        raw.push(1); // 1 rule
        raw.push(0x00); // default rule mode
        // item 0x03: domain_suffix ["github.com"]
        raw.push(0x03);
        raw.push(1);
        raw.push(10);
        raw.extend_from_slice(b"github.com");
        // item 0x06: ip_cidr (1.1.1.0 - 1.1.1.255)
        raw.push(0x06);
        raw.push(1); // IPSet version 1
        raw.extend_from_slice(&1u64.to_be_bytes());
        raw.push(4);
        raw.extend_from_slice(&[1, 1, 1, 0]);
        raw.push(4);
        raw.extend_from_slice(&[1, 1, 1, 255]);
        // item 0x08: port [443]
        raw.push(0x08);
        raw.push(1);
        raw.extend_from_slice(&443u16.to_be_bytes());
        raw.push(0xFF); // end of rule

        let mut enc = ZlibEncoder::new(Vec::new(), Compression::default());
        enc.write_all(&raw).unwrap();
        let compressed = enc.finish().unwrap();

        let mut srs = Vec::new();
        srs.extend_from_slice(b"SRS");
        srs.push(2);
        srs.extend_from_slice(&compressed);

        let parsed = parse_srs_binary(&srs).unwrap();
        assert_eq!(parsed.domain_suffixes, vec!["github.com"]);
        assert_eq!(
            parsed.ip_cidrs,
            vec!["1.1.1.0/24".parse::<IpCidr>().unwrap()]
        );
        assert_eq!(parsed.ports, vec![443]);
    }
}
