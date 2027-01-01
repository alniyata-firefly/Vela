//! Native sing-box `.srs` (v1/v2/v3) binary rule-set parser and plain-text rule-set loaders.

use std::collections::HashSet;
use std::io::Read;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use anyhow::{Context, bail};
use cidr::IpCidr;
use flate2::read::ZlibDecoder;
use sha2::{Digest, Sha256};

use crate::model::{RuleSetFormat, hex_encode};

/// Default maximum raw size accepted for any single rule-set payload (16 MiB).
pub const DEFAULT_MAX_RULESET_BYTES: usize = 16 * 1024 * 1024;
/// Default maximum inflated size for `.srs` zlib payloads (64 MiB) to guard against zip bombs.
pub const DEFAULT_MAX_SRS_DECOMPRESSED_BYTES: usize = 64 * 1024 * 1024;

#[derive(Clone, Debug, Default)]
pub struct RuleSetData {
    pub domains: Vec<String>,
    pub domain_suffixes: Vec<String>,
    pub domain_keywords: Vec<String>,
    pub domain_regexes: Vec<String>,
    pub ip_cidrs: Vec<IpCidr>,
    pub src_ip_cidrs: Vec<IpCidr>,
    pub ports: Vec<u16>,
    pub port_ranges: Vec<(u16, u16)>,
    pub src_ports: Vec<u16>,
    pub src_port_ranges: Vec<(u16, u16)>,
    pub process_names: Vec<String>,
    pub process_paths: Vec<String>,
    pub networks: Vec<String>,
}

impl RuleSetData {
    pub fn parse_by_format(format: RuleSetFormat, payload: &[u8]) -> anyhow::Result<Self> {
        Self::parse_by_format_limited(format, payload, DEFAULT_MAX_RULESET_BYTES)
    }

    pub fn parse_by_format_limited(
        format: RuleSetFormat,
        payload: &[u8],
        max_bytes: usize,
    ) -> anyhow::Result<Self> {
        let limit = if max_bytes == 0 {
            DEFAULT_MAX_RULESET_BYTES
        } else {
            max_bytes
        };
        if payload.len() > limit {
            bail!(
                "ruleset payload size {} bytes exceeds safety limit {} bytes",
                payload.len(),
                limit
            );
        }
        match format {
            RuleSetFormat::SrsBinary => parse_srs_binary(payload),
            RuleSetFormat::PlainDomain => Ok(parse_plain_domain_ruleset(
                std::str::from_utf8(payload).context("plain domain ruleset is not valid UTF-8")?,
            )),
            RuleSetFormat::PlainIpCidr => Ok(parse_plain_cidr_ruleset(
                std::str::from_utf8(payload).context("plain cidr ruleset is not valid UTF-8")?,
            )),
            RuleSetFormat::PlainClassical => Ok(parse_plain_classical_ruleset(
                std::str::from_utf8(payload)
                    .context("plain classical ruleset is not valid UTF-8")?,
            )),
            RuleSetFormat::ClashYamlDomain => Ok(parse_clash_yaml_domain_ruleset(
                std::str::from_utf8(payload)
                    .context("clash yaml domain ruleset is not valid UTF-8")?,
            )),
            RuleSetFormat::ClashYamlIpCidr => Ok(parse_clash_yaml_cidr_ruleset(
                std::str::from_utf8(payload)
                    .context("clash yaml ipcidr ruleset is not valid UTF-8")?,
            )),
            RuleSetFormat::ClashYamlClassical => Ok(parse_clash_yaml_classical_ruleset(
                std::str::from_utf8(payload)
                    .context("clash yaml classical ruleset is not valid UTF-8")?,
            )),
        }
    }

    pub fn merge_from(&mut self, other: Self) {
        self.domains.extend(other.domains);
        self.domain_suffixes.extend(other.domain_suffixes);
        self.domain_keywords.extend(other.domain_keywords);
        self.domain_regexes.extend(other.domain_regexes);
        self.ip_cidrs.extend(other.ip_cidrs);
        self.src_ip_cidrs.extend(other.src_ip_cidrs);
        self.ports.extend(other.ports);
        self.port_ranges.extend(other.port_ranges);
        self.src_ports.extend(other.src_ports);
        self.src_port_ranges.extend(other.src_port_ranges);
        self.process_names.extend(other.process_names);
        self.process_paths.extend(other.process_paths);
        self.networks.extend(other.networks);
    }
}

pub fn verify_sha256(payload: &[u8], expected_hex: &str) -> bool {
    let actual = hex_encode(&Sha256::digest(payload));
    actual.eq_ignore_ascii_case(expected_hex.trim())
}

/// Convert a Clash wildcard domain pattern (e.g. `*.google.com`, `a.*.example.com`) into a regex.
pub fn wildcard_domain_to_regex(pattern: &str) -> String {
    let norm = normalize_domain(pattern);
    let mut out = String::with_capacity(norm.len() * 2 + 4);
    out.push('^');
    let mut chars = norm.chars().peekable();
    while let Some(c) = chars.next() {
        match c {
            '*' => {
                if chars.peek() == Some(&'*') {
                    chars.next();
                    out.push_str(".*");
                } else {
                    out.push_str("[^.]+");
                }
            }
            '?' => out.push_str("[^.]"),
            '+' | '.' | '(' | ')' | '[' | ']' | '{' | '}' | '^' | '$' | '|' | '\\' => {
                out.push('\\');
                out.push(c);
            }
            other => out.push(other),
        }
    }
    out.push('$');
    out
}

fn push_domain_item(data: &mut RuleSetData, raw_item: &str) {
    let line = raw_item.trim();
    if line.is_empty() {
        return;
    }
    if let Some(exact) = line.strip_prefix("full:") {
        data.domains.push(normalize_domain(exact));
    } else if let Some(kw) = line.strip_prefix("keyword:") {
        let k = kw.trim().to_ascii_lowercase();
        if !k.is_empty() {
            data.domain_keywords.push(k);
        }
    } else if let Some(re) = line.strip_prefix("regexp:") {
        let r = re.trim();
        if !r.is_empty() {
            data.domain_regexes.push(r.to_owned());
        }
    } else if let Some(suffix) = line
        .strip_prefix("domain:")
        .or_else(|| line.strip_prefix("+."))
        .or_else(|| line.strip_prefix('.'))
    {
        if suffix.contains('*') || suffix.contains('?') {
            data.domain_regexes.push(wildcard_domain_to_regex(suffix));
        } else {
            data.domain_suffixes.push(normalize_domain(suffix));
        }
    } else if line.contains('*') || line.contains('?') {
        data.domain_regexes.push(wildcard_domain_to_regex(line));
    } else {
        data.domain_suffixes.push(normalize_domain(line));
    }
}

pub fn parse_plain_domain_ruleset(text: &str) -> RuleSetData {
    let mut data = RuleSetData::default();
    for raw in text.lines() {
        let line = raw.split('#').next().unwrap_or("").trim();
        if !line.is_empty() {
            push_domain_item(&mut data, line);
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

fn push_classical_item(data: &mut RuleSetData, raw_line: &str) {
    let line = raw_line.trim();
    if line.is_empty() {
        return;
    }
    let parts: Vec<&str> = line.split(',').map(str::trim).collect();
    if parts.len() >= 2 {
        let kind = parts[0].to_ascii_uppercase();
        let val = parts[1];
        if val.is_empty() {
            return;
        }
        match kind.as_str() {
            "DOMAIN" => data.domains.push(normalize_domain(val)),
            "DOMAIN-SUFFIX" => data.domain_suffixes.push(normalize_domain(val)),
            "DOMAIN-KEYWORD" => data.domain_keywords.push(val.to_ascii_lowercase()),
            "DOMAIN-REGEX" => data.domain_regexes.push(val.to_owned()),
            "DOMAIN-WILDCARD" => data.domain_regexes.push(wildcard_domain_to_regex(val)),
            "IP-CIDR" | "IP-CIDR6" => {
                if let Ok(cidr) = val.parse::<IpCidr>() {
                    data.ip_cidrs.push(cidr);
                } else if let Ok(ip) = val.parse::<IpAddr>() {
                    data.ip_cidrs.push(IpCidr::new_host(ip));
                }
            }
            "SRC-IP-CIDR" => {
                if let Ok(cidr) = val.parse::<IpCidr>() {
                    data.src_ip_cidrs.push(cidr);
                } else if let Ok(ip) = val.parse::<IpAddr>() {
                    data.src_ip_cidrs.push(IpCidr::new_host(ip));
                }
            }
            "DST-PORT" => parse_port_spec_into(val, &mut data.ports, &mut data.port_ranges),
            "SRC-PORT" => parse_port_spec_into(val, &mut data.src_ports, &mut data.src_port_ranges),
            "PROCESS-NAME" => data.process_names.push(val.to_ascii_lowercase()),
            "PROCESS-PATH" => data.process_paths.push(val.to_ascii_lowercase()),
            "NETWORK" => data.networks.push(val.to_ascii_lowercase()),
            _ => {}
        }
    } else if let Ok(cidr) = line.parse::<IpCidr>() {
        data.ip_cidrs.push(cidr);
    } else {
        push_domain_item(data, line);
    }
}

fn parse_port_spec_into(raw: &str, exact: &mut Vec<u16>, ranges: &mut Vec<(u16, u16)>) {
    for token in raw.split('/') {
        let t = token.trim();
        if let Some((a, b)) = t.split_once('-').or_else(|| t.split_once(':')) {
            if let (Ok(s), Ok(e)) = (a.trim().parse::<u16>(), b.trim().parse::<u16>()) {
                ranges.push((s.min(e), s.max(e)));
            }
        } else if let Ok(n) = t.parse::<u16>() {
            exact.push(n);
        }
    }
}

pub fn parse_plain_classical_ruleset(text: &str) -> RuleSetData {
    let mut data = RuleSetData::default();
    for raw in text.lines() {
        let line = strip_yaml_unquoted_comment(raw).trim();
        if !line.is_empty() {
            push_classical_item(&mut data, line);
        }
    }
    data
}

/// Streaming zero-DOM extractor for Clash YAML rule-provider files (`payload: [...]` or `- item`).
fn extract_clash_yaml_payload_items(text: &str) -> Vec<String> {
    let mut items = Vec::new();
    let mut in_payload = false;
    let mut saw_payload_key = false;

    for raw in text.lines() {
        let line = strip_yaml_unquoted_comment(raw);
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed == "---" || trimmed == "..." {
            continue;
        }
        if let Some(rest) = trimmed.strip_prefix("payload:") {
            saw_payload_key = true;
            in_payload = true;
            let inline = rest.trim();
            if let Some(inner) = inline.strip_prefix('[').and_then(|s| s.strip_suffix(']')) {
                for part in split_yaml_flow_items(inner) {
                    let v = unquote_yaml_scalar(part);
                    if !v.is_empty() {
                        items.push(v);
                    }
                }
                in_payload = false;
            }
            continue;
        }
        // Another top-level key terminates `payload:` block.
        if in_payload
            && !line.starts_with(' ')
            && !line.starts_with('\t')
            && !trimmed.starts_with('-')
        {
            if trimmed.contains(':') {
                in_payload = false;
                continue;
            }
        }
        if let Some(item) = trimmed.strip_prefix("- ") {
            if in_payload || !saw_payload_key {
                let v = unquote_yaml_scalar(item.trim());
                if !v.is_empty() {
                    items.push(v);
                }
            }
        } else if !saw_payload_key && !trimmed.ends_with(':') {
            let v = unquote_yaml_scalar(trimmed);
            if !v.is_empty() {
                items.push(v);
            }
        }
    }
    items
}

fn strip_yaml_unquoted_comment(line: &str) -> &str {
    let mut in_single = false;
    let mut in_double = false;
    let mut prev_escape = false;
    for (idx, ch) in line.char_indices() {
        if in_double {
            if prev_escape {
                prev_escape = false;
            } else if ch == '\\' {
                prev_escape = true;
            } else if ch == '"' {
                in_double = false;
            }
        } else if in_single {
            if ch == '\'' {
                in_single = false;
            }
        } else {
            match ch {
                '\'' => in_single = true,
                '"' => in_double = true,
                '#' => return &line[..idx],
                _ => {}
            }
        }
    }
    line
}

fn split_yaml_flow_items(inner: &str) -> Vec<&str> {
    let mut out = Vec::new();
    let mut start = 0usize;
    let mut in_single = false;
    let mut in_double = false;
    let mut prev_escape = false;
    for (idx, ch) in inner.char_indices() {
        if in_double {
            if prev_escape {
                prev_escape = false;
            } else if ch == '\\' {
                prev_escape = true;
            } else if ch == '"' {
                in_double = false;
            }
        } else if in_single {
            if ch == '\'' {
                in_single = false;
            }
        } else {
            match ch {
                '\'' => in_single = true,
                '"' => in_double = true,
                ',' => {
                    out.push(inner[start..idx].trim());
                    start = idx + 1;
                }
                _ => {}
            }
        }
    }
    let tail = inner[start..].trim();
    if !tail.is_empty() {
        out.push(tail);
    }
    out
}

fn unquote_yaml_scalar(raw: &str) -> String {
    let s = raw.trim();
    if s.len() >= 2 && s.starts_with('\'') && s.ends_with('\'') {
        s[1..s.len() - 1].replace("''", "'")
    } else if s.len() >= 2 && s.starts_with('"') && s.ends_with('"') {
        s[1..s.len() - 1]
            .replace("\\\"", "\"")
            .replace("\\\\", "\\")
    } else {
        s.to_owned()
    }
}

pub fn parse_clash_yaml_domain_ruleset(text: &str) -> RuleSetData {
    let mut data = RuleSetData::default();
    for item in extract_clash_yaml_payload_items(text) {
        push_domain_item(&mut data, &item);
    }
    data
}

pub fn parse_clash_yaml_cidr_ruleset(text: &str) -> RuleSetData {
    let mut data = RuleSetData::default();
    for item in extract_clash_yaml_payload_items(text) {
        if let Ok(cidr) = item.parse::<IpCidr>() {
            data.ip_cidrs.push(cidr);
        } else if let Ok(ip) = item.parse::<IpAddr>() {
            data.ip_cidrs.push(IpCidr::new_host(ip));
        }
    }
    data
}

pub fn parse_clash_yaml_classical_ruleset(text: &str) -> RuleSetData {
    let mut data = RuleSetData::default();
    for item in extract_clash_yaml_payload_items(text) {
        push_classical_item(&mut data, &item);
    }
    data
}

pub fn normalize_domain(raw: &str) -> String {
    raw.trim().trim_end_matches('.').to_ascii_lowercase()
}

/// Parse sing-box binary `.srs` rule-set (magic `SRS`, version 1..=4, zlib compressed payload).
pub fn parse_srs_binary(bytes: &[u8]) -> anyhow::Result<RuleSetData> {
    if bytes.len() < 4 || &bytes[0..3] != b"SRS" {
        bail!("invalid .srs magic header");
    }
    let version = bytes[3];
    if version == 0 || version > 4 {
        bail!("unsupported .srs version: {version}");
    }

    let decoder = ZlibDecoder::new(&bytes[4..]);
    let mut decompressed = Vec::new();
    decoder
        .take((DEFAULT_MAX_SRS_DECOMPRESSED_BYTES + 1) as u64)
        .read_to_end(&mut decompressed)
        .context("failed to inflate .srs zlib payload")?;
    if decompressed.len() > DEFAULT_MAX_SRS_DECOMPRESSED_BYTES {
        bail!(
            ".srs decompressed payload exceeds safety cap ({} bytes)",
            DEFAULT_MAX_SRS_DECOMPRESSED_BYTES
        );
    }

    let mut cur = Cursor::new(&decompressed);
    let rule_count = cur.read_uvarint()? as usize;
    let mut out = RuleSetData::default();
    for _ in 0..rule_count {
        read_srs_rule(&mut cur, &mut out, 0)?;
    }
    Ok(out)
}

const MAX_SRS_LOGICAL_DEPTH: usize = 100;

fn read_srs_rule(cur: &mut Cursor<'_>, out: &mut RuleSetData, depth: usize) -> anyhow::Result<()> {
    if depth > MAX_SRS_LOGICAL_DEPTH {
        bail!(".srs logical rule nested too deep");
    }
    let mode = cur.read_u8()?;
    match mode {
        // Default headless rule (0x00) — matches SagerNet/sing-box common/srs/binary.go
        0x00 => {
            loop {
                let item_type = cur.read_u8()?;
                match item_type {
                    0xFF => {
                        // ruleItemFinal followed by 1-byte invert flag
                        let _invert = cur.read_u8()?;
                        break;
                    }
                    0x00 => {
                        // ruleItemQueryType: []uint16 BE
                        let n = cur.read_uvarint()? as usize;
                        for _ in 0..n {
                            let _ = cur.read_u16_be()?;
                        }
                    }
                    0x01 => {
                        // ruleItemNetwork: []string
                        for net in cur.read_string_list()? {
                            out.networks.push(net.to_ascii_lowercase());
                        }
                    }
                    0x02 => {
                        // ruleItemDomain: sing/common/domain.Matcher succinct trie
                        read_srs_domain_matcher(cur, out)?;
                    }
                    0x03 => {
                        // ruleItemDomainKeyword: []string
                        for kw in cur.read_string_list()? {
                            out.domain_keywords.push(kw.to_ascii_lowercase());
                        }
                    }
                    0x04 => {
                        // ruleItemDomainRegex: []string
                        out.domain_regexes.extend(cur.read_string_list()?);
                    }
                    0x05 => {
                        // ruleItemSourceIPCIDR: netipx.IPSet
                        let budget = srs_cidr_budget(out);
                        let cidrs = read_srs_ip_set(cur, budget)?;
                        out.src_ip_cidrs.extend(cidrs);
                    }
                    0x06 => {
                        // ruleItemIPCIDR: netipx.IPSet
                        let budget = srs_cidr_budget(out);
                        let cidrs = read_srs_ip_set(cur, budget)?;
                        out.ip_cidrs.extend(cidrs);
                    }
                    0x07 => {
                        // ruleItemSourcePort: []uint16 BE
                        let n = cur.read_uvarint()? as usize;
                        for _ in 0..n {
                            out.src_ports.push(cur.read_u16_be()?);
                        }
                    }
                    0x08 => {
                        // ruleItemSourcePortRange: []string (e.g. "1000:2000")
                        for spec in cur.read_string_list()? {
                            parse_port_spec_into(
                                &spec,
                                &mut out.src_ports,
                                &mut out.src_port_ranges,
                            );
                        }
                    }
                    0x09 => {
                        // ruleItemPort: []uint16 BE
                        let n = cur.read_uvarint()? as usize;
                        for _ in 0..n {
                            out.ports.push(cur.read_u16_be()?);
                        }
                    }
                    0x0A => {
                        // ruleItemPortRange: []string (e.g. "8000:9000")
                        for spec in cur.read_string_list()? {
                            parse_port_spec_into(&spec, &mut out.ports, &mut out.port_ranges);
                        }
                    }
                    0x0B => {
                        // ruleItemProcessName: []string
                        for p in cur.read_string_list()? {
                            out.process_names.push(p.to_ascii_lowercase());
                        }
                    }
                    0x0C => {
                        // ruleItemProcessPath: []string
                        for p in cur.read_string_list()? {
                            out.process_paths.push(p.to_ascii_lowercase());
                        }
                    }
                    0x0D | 0x0E | 0x0F | 0x11 | 0x17 => {
                        // package_name, wifi_ssid, wifi_bssid, process_path_regex, package_name_regex
                        let _ = cur.read_string_list()?;
                    }
                    0x10 => {
                        // ruleItemAdGuardDomain: sing/common/domain.AdGuardMatcher succinct trie
                        read_srs_adguard_matcher(cur, out)?;
                    }
                    0x12 => {
                        // ruleItemNetworkType: []uint8
                        let n = cur.read_uvarint()? as usize;
                        let _ = cur.read_bytes(n)?;
                    }
                    0x13 | 0x14 => {
                        // ruleItemNetworkIsExpensive / ruleItemNetworkIsConstrained (0-byte flags)
                    }
                    0x15 => {
                        // ruleItemNetworkInterfaceAddress: map[u8][]Prefix
                        let map_len = cur.read_uvarint()? as usize;
                        for _ in 0..map_len {
                            let _iface_type = cur.read_u8()?;
                            let pfx_count = cur.read_uvarint()? as usize;
                            for _ in 0..pfx_count {
                                skip_srs_prefix(cur)?;
                            }
                        }
                    }
                    0x16 => {
                        // ruleItemDefaultInterfaceAddress: []Prefix
                        let pfx_count = cur.read_uvarint()? as usize;
                        for _ in 0..pfx_count {
                            skip_srs_prefix(cur)?;
                        }
                    }
                    other => {
                        bail!("unsupported .srs rule item type: 0x{other:02x}");
                    }
                }
            }
        }
        // Logical rule (0x01): mode byte (0=AND, 1=OR) + sub-rule count + sub-rules + invert flag
        0x01 => {
            let logical_mode = cur.read_u8()?;
            if logical_mode > 1 {
                bail!("unsupported .srs logical rule mode: {logical_mode}");
            }
            let sub_count = cur.read_uvarint()? as usize;
            for _ in 0..sub_count {
                read_srs_rule(cur, out, depth + 1)?;
            }
            let _invert = cur.read_u8()?;
        }
        other => bail!("unsupported .srs rule mode: 0x{other:02x}"),
    }
    Ok(())
}

fn skip_srs_prefix(cur: &mut Cursor<'_>) -> anyhow::Result<()> {
    let _ip = cur.read_ip_bytes()?;
    let _prefix_bits = cur.read_u8()?;
    Ok(())
}

/// Maximum total number of CIDRs a single `.srs` payload may expand to (guards against crafted
/// IPv6 ranges that each expand to ~254 prefixes within the decompression cap).
pub const MAX_SRS_EXPANDED_CIDRS: usize = 2_000_000;
/// Minimum encoded size of one IPSet range: two (uvarint len + 4 address bytes) entries.
const MIN_SRS_IP_RANGE_BYTES: usize = 10;

fn srs_cidr_budget(out: &RuleSetData) -> usize {
    MAX_SRS_EXPANDED_CIDRS.saturating_sub(out.ip_cidrs.len() + out.src_ip_cidrs.len())
}

/// sing-box `netipx.IPSet` binary encoding: version(u8=1), range_count(u64 BE),
/// followed by pairs of (from_ip_bytes, to_ip_bytes) length-prefixed with uvarint (4 or 16 bytes).
fn read_srs_ip_set(cur: &mut Cursor<'_>, budget: usize) -> anyhow::Result<Vec<IpCidr>> {
    let ver = cur.read_u8()?;
    if ver != 1 {
        bail!("unsupported .srs IPSet version: {ver}");
    }
    let count = cur.read_u64_be()?;
    let max_ranges = (cur.remaining() / MIN_SRS_IP_RANGE_BYTES) as u64;
    if count > max_ranges {
        bail!("malformed .srs IPSet: range count {count} exceeds remaining payload");
    }
    let count = count as usize;
    let mut cidrs = Vec::with_capacity(count.min(budget));
    for _ in 0..count {
        let from = cur.read_ip_bytes()?;
        let to = cur.read_ip_bytes()?;
        if !range_to_cidrs(from, to, &mut cidrs, budget) {
            bail!(".srs IPSet expands to more than {MAX_SRS_EXPANDED_CIDRS} CIDRs");
        }
    }
    Ok(cidrs)
}

/// Read raw reversed keys from a `github.com/sagernet/sing/common/domain` LOUDS succinctSet.
/// Wire format: version(u8, usually 0), leaves([]u64 BE), labelBitmap([]u64 BE), labels([]u8).
/// In `labelBitmap`: `0` = child edge label, `1` = end-of-node separator.
fn read_srs_succinct_keys(cur: &mut Cursor<'_>) -> anyhow::Result<Vec<String>> {
    let _ver = cur.read_u8()?;
    let leaves_count = cur.read_count(8)?;
    let mut leaves = Vec::with_capacity(leaves_count);
    for _ in 0..leaves_count {
        leaves.push(cur.read_u64_be()?);
    }
    let label_bitmaps_count = cur.read_count(8)?;
    let mut label_bitmaps = Vec::with_capacity(label_bitmaps_count);
    for _ in 0..label_bitmaps_count {
        label_bitmaps.push(cur.read_u64_be()?);
    }
    let labels_len = cur.read_uvarint()? as usize;
    let labels = cur.read_bytes(labels_len)?;

    if label_bitmaps.is_empty() && labels.is_empty() {
        return Ok(Vec::new());
    }

    let mut ones_count = 0usize;
    let mut last_one_index: Option<usize> = None;
    for (word_idx, &word) in label_bitmaps.iter().enumerate() {
        ones_count += word.count_ones() as usize;
        if word != 0 {
            last_one_index = Some((word_idx << 6) | (63 - word.leading_zeros() as usize));
        }
    }
    let Some(last_one) = last_one_index else {
        bail!("malformed .srs succinct domain set: empty label bitmap");
    };
    let zeros_count = (last_one + 1).saturating_sub(ones_count);
    if ones_count != zeros_count + 1 || labels.len() != zeros_count {
        bail!(
            "malformed .srs succinct domain set: ones={ones_count} zeros={zeros_count} labels={}",
            labels.len()
        );
    }

    // Build `node_starts[node_id]`: bit position of node `node_id`'s first child edge.
    // The terminating `1`-bit for node `node_id` sits at `node_starts[node_id + 1] - 1`.
    let mut node_starts = Vec::with_capacity(ones_count + 1);
    node_starts.push(0usize);
    for (word_idx, &word) in label_bitmaps.iter().enumerate() {
        let mut w = word;
        let base = word_idx << 6;
        while w != 0 {
            let tz = w.trailing_zeros() as usize;
            node_starts.push(base + tz + 1);
            w &= w - 1;
        }
    }

    let get_leaf = |node_id: usize| -> bool {
        leaves
            .get(node_id >> 6)
            .is_some_and(|w| (w >> (node_id & 63)) & 1 != 0)
    };

    let mut keys = Vec::new();
    let mut cur_bytes: Vec<u8> = Vec::with_capacity(128);
    if get_leaf(0) {
        keys.push(String::new());
    }

    // Iterative DFS matching `sing/common/domain/set.go::keys()`.
    // Stack entries: (node_id, next_bm_idx, end_bm_idx).
    let mut stack: Vec<(usize, usize, usize)> = vec![(0, node_starts[0], node_starts[1] - 1)];
    while let Some(top) = stack.last_mut() {
        if top.1 >= top.2 {
            stack.pop();
            if !stack.is_empty() {
                cur_bytes.pop();
            }
            continue;
        }
        let node_id = top.0;
        let bm_idx = top.1;
        top.1 += 1;

        let label_idx = bm_idx - node_id;
        cur_bytes.push(labels[label_idx]);
        let next_node_id = label_idx + 1;
        if get_leaf(next_node_id) {
            if let Ok(s) = std::str::from_utf8(&cur_bytes) {
                keys.push(s.to_owned());
            }
        }
        let next_start = node_starts[next_node_id];
        let next_end = node_starts[next_node_id + 1] - 1;
        stack.push((next_node_id, next_start, next_end));
    }

    Ok(keys)
}

fn reverse_domain_runes(s: &str) -> String {
    s.chars().rev().collect()
}

/// Read `sing/common/domain.Matcher` succinct trie and extract exact + suffix domains
/// following upstream `Matcher::Dump()`.
fn read_srs_domain_matcher(cur: &mut Cursor<'_>, out: &mut RuleSetData) -> anyhow::Result<()> {
    const PREFIX_LABEL: char = '\r';
    const ROOT_LABEL: char = '\n';

    let raw_keys = read_srs_succinct_keys(cur)?;
    let mut domain_set: HashSet<String> = HashSet::new();
    let mut prefix_set: HashSet<String> = HashSet::new();
    let mut root_suffixes: Vec<String> = Vec::new();

    for key in raw_keys {
        if key.is_empty() {
            continue;
        }
        let rev = reverse_domain_runes(&key);
        if let Some(rest) = rev.strip_prefix(PREFIX_LABEL) {
            if !rest.is_empty() {
                prefix_set.insert(rest.to_owned());
            }
        } else if let Some(rest) = rev.strip_prefix(ROOT_LABEL) {
            if !rest.is_empty() {
                root_suffixes.push(rest.to_owned());
            }
        } else {
            domain_set.insert(rev);
        }
    }

    for suffix in root_suffixes {
        let norm = normalize_domain(suffix.trim_start_matches('.'));
        if !norm.is_empty() {
            out.domain_suffixes.push(norm);
        }
    }
    for raw_prefix in prefix_set {
        if let Some(root_domain) = raw_prefix.strip_prefix('.') {
            domain_set.remove(root_domain);
            let norm = normalize_domain(root_domain);
            if !norm.is_empty() {
                out.domain_suffixes.push(norm);
            }
        } else {
            let norm = normalize_domain(&raw_prefix);
            if !norm.is_empty() {
                out.domain_suffixes.push(norm);
            }
        }
    }
    for domain in domain_set {
        let norm = normalize_domain(&domain);
        if !norm.is_empty() {
            out.domains.push(norm);
        }
    }
    Ok(())
}

/// Read `sing/common/domain.AdGuardMatcher` succinct trie (`\r`, `\n`, `\x08`, `*`).
fn read_srs_adguard_matcher(cur: &mut Cursor<'_>, out: &mut RuleSetData) -> anyhow::Result<()> {
    const PREFIX_LABEL: char = '\r';
    const ROOT_LABEL: char = '\n';
    const SUFFIX_LABEL: char = '\x08';

    let raw_keys = read_srs_succinct_keys(cur)?;
    for key in raw_keys {
        if key.is_empty() {
            continue;
        }
        let rev = reverse_domain_runes(&key);
        let is_root_suffix = rev.starts_with(ROOT_LABEL);
        let is_prefix = rev.starts_with(PREFIX_LABEL);
        let trimmed = rev
            .trim_start_matches([ROOT_LABEL, PREFIX_LABEL])
            .trim_end_matches(SUFFIX_LABEL);
        if trimmed.is_empty() {
            continue;
        }
        if trimmed.contains('*') {
            out.domain_regexes.push(wildcard_domain_to_regex(trimmed));
        } else if is_root_suffix || is_prefix {
            let norm = normalize_domain(trimmed.trim_start_matches('.'));
            if !norm.is_empty() {
                out.domain_suffixes.push(norm);
            }
        } else {
            let norm = normalize_domain(trimmed);
            if !norm.is_empty() {
                out.domains.push(norm);
            }
        }
    }
    Ok(())
}

/// Expand `[from, to]` into CIDRs appended to `out`; returns `false` once `out` would exceed
/// `max_total` entries (the expansion stops immediately).
fn range_to_cidrs(from: IpAddr, to: IpAddr, out: &mut Vec<IpCidr>, max_total: usize) -> bool {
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
                    if out.len() >= max_total {
                        return false;
                    }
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
                    if out.len() >= max_total {
                        return false;
                    }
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
    true
}

struct Cursor<'a> {
    buf: &'a [u8],
    pos: usize,
}

impl<'a> Cursor<'a> {
    fn new(buf: &'a [u8]) -> Self {
        Self { buf, pos: 0 }
    }

    fn remaining(&self) -> usize {
        self.buf.len().saturating_sub(self.pos)
    }

    /// Read a uvarint element count and reject it when `count * min_item_bytes` cannot fit in the
    /// remaining payload (prevents attacker-controlled `Vec::with_capacity` / huge loops).
    fn read_count(&mut self, min_item_bytes: usize) -> anyhow::Result<usize> {
        let count = self.read_uvarint()?;
        let max = (self.remaining() / min_item_bytes.max(1)) as u64;
        if count > max {
            bail!("malformed .srs: element count {count} exceeds remaining payload");
        }
        Ok(count as usize)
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
        let count = self.read_count(1)?;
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

    fn encode_test_succinct_domain_matcher(domains: &[&str], suffixes: &[&str]) -> Vec<u8> {
        let mut keys: Vec<String> = Vec::new();
        for &d in domains {
            keys.push(reverse_domain_runes(d));
        }
        for &s in suffixes {
            keys.push(reverse_domain_runes(&format!("\n{s}")));
        }
        keys.sort();
        keys.dedup();

        let mut leaves: Vec<u64> = Vec::new();
        let mut bitmap: Vec<u64> = Vec::new();
        let mut labels: Vec<u8> = Vec::new();
        let set_bit = |bm: &mut Vec<u64>, idx: usize, v: u64| {
            while (idx >> 6) >= bm.len() {
                bm.push(0);
            }
            bm[idx >> 6] |= v << (idx & 63);
        };
        let mut queue: Vec<(usize, usize, usize)> = vec![(0, keys.len(), 0)];
        let mut i = 0usize;
        let mut l_idx = 0usize;
        while i < queue.len() {
            let (mut s, e, col) = queue[i];
            if s < e && col == keys[s].len() {
                s += 1;
                set_bit(&mut leaves, i, 1);
            }
            let mut j = s;
            while j < e {
                let frm = j;
                let ch = keys[frm].as_bytes()[col];
                while j < e && keys[j].as_bytes()[col] == ch {
                    j += 1;
                }
                queue.push((frm, j, col + 1));
                labels.push(ch);
                set_bit(&mut bitmap, l_idx, 0);
                l_idx += 1;
            }
            set_bit(&mut bitmap, l_idx, 1);
            l_idx += 1;
            i += 1;
        }

        fn push_uvarint(dst: &mut Vec<u8>, mut v: u64) {
            loop {
                let mut b = (v & 0x7f) as u8;
                v >>= 7;
                if v != 0 {
                    b |= 0x80;
                }
                dst.push(b);
                if v == 0 {
                    break;
                }
            }
        }

        let mut out = Vec::new();
        out.push(0u8); // version 0
        push_uvarint(&mut out, leaves.len() as u64);
        for w in &leaves {
            out.extend_from_slice(&w.to_be_bytes());
        }
        push_uvarint(&mut out, bitmap.len() as u64);
        for w in &bitmap {
            out.extend_from_slice(&w.to_be_bytes());
        }
        push_uvarint(&mut out, labels.len() as u64);
        out.extend_from_slice(&labels);
        out
    }

    #[test]
    fn parses_valid_srs_v2_binary_payload_with_domains_and_ipset() {
        // Construct a real sing-box SRS v2 payload matching common/srs/binary.go:
        // ruleItemDomain (0x02 succinct trie), ruleItemDomainKeyword (0x03),
        // ruleItemIPCIDR (0x06), ruleItemPort (0x09), ruleItemPortRange (0x0A),
        // ruleItemFinal (0xFF) + invert(0x00).
        let mut raw = Vec::new();
        raw.push(1); // 1 rule
        raw.push(0x00); // default rule mode
        // item 0x02: domain.Matcher succinct trie (exact "api.baidu.com", suffix "github.com")
        raw.push(0x02);
        raw.extend_from_slice(&encode_test_succinct_domain_matcher(
            &["api.baidu.com"],
            &["github.com"],
        ));
        // item 0x03: domain_keyword ["bilibili"]
        raw.push(0x03);
        raw.push(1);
        raw.push(8);
        raw.extend_from_slice(b"bilibili");
        // item 0x06: ip_cidr (1.1.1.0 - 1.1.1.255)
        raw.push(0x06);
        raw.push(1); // IPSet version 1
        raw.extend_from_slice(&1u64.to_be_bytes());
        raw.push(4);
        raw.extend_from_slice(&[1, 1, 1, 0]);
        raw.push(4);
        raw.extend_from_slice(&[1, 1, 1, 255]);
        // item 0x09: port [443]
        raw.push(0x09);
        raw.push(1);
        raw.extend_from_slice(&443u16.to_be_bytes());
        // item 0x0A: port_range ["8000:8080"]
        raw.push(0x0A);
        raw.push(1);
        raw.push(9);
        raw.extend_from_slice(b"8000:8080");
        raw.push(0xFF); // ruleItemFinal
        raw.push(0x00); // invert = false

        let mut enc = ZlibEncoder::new(Vec::new(), Compression::default());
        enc.write_all(&raw).unwrap();
        let compressed = enc.finish().unwrap();

        let mut srs = Vec::new();
        srs.extend_from_slice(b"SRS");
        srs.push(2);
        srs.extend_from_slice(&compressed);

        let parsed = parse_srs_binary(&srs).unwrap();
        assert_eq!(parsed.domains, vec!["api.baidu.com"]);
        assert_eq!(parsed.domain_suffixes, vec!["github.com"]);
        assert_eq!(parsed.domain_keywords, vec!["bilibili"]);
        assert_eq!(
            parsed.ip_cidrs,
            vec!["1.1.1.0/24".parse::<IpCidr>().unwrap()]
        );
        assert_eq!(parsed.ports, vec![443]);
        assert_eq!(parsed.port_ranges, vec![(8000, 8080)]);
    }

    #[test]
    fn parses_clash_yaml_and_classical_rulesets_and_enforces_size_limit() {
        let yaml_domain = r#"
payload:
  - '+.google.com' # google
  - "full:api.github.com"
  - '*.cdn.example.org'
  - baidu.com
"#;
        let dom = parse_clash_yaml_domain_ruleset(yaml_domain);
        assert_eq!(dom.domains, vec!["api.github.com"]);
        assert_eq!(dom.domain_suffixes, vec!["google.com", "baidu.com"]);
        assert_eq!(dom.domain_regexes, vec!["^[^.]+\\.cdn\\.example\\.org$"]);

        let yaml_cidr = "payload: ['1.1.1.0/24', \"2400:3200::/32\"]";
        let cidr = parse_clash_yaml_cidr_ruleset(yaml_cidr);
        assert_eq!(cidr.ip_cidrs.len(), 2);

        let yaml_classical = r#"
payload:
  - 'DOMAIN,exact.test'
  - 'DOMAIN-SUFFIX,openai.com'
  - 'DOMAIN-KEYWORD,chatgpt'
  - 'IP-CIDR,8.8.8.0/24,no-resolve'
  - 'SRC-IP-CIDR,192.168.1.0/24'
  - 'DST-PORT,443/8000-8080'
  - 'PROCESS-NAME,curl'
  - 'NETWORK,udp'
"#;
        let cl = parse_clash_yaml_classical_ruleset(yaml_classical);
        assert_eq!(cl.domains, vec!["exact.test"]);
        assert_eq!(cl.domain_suffixes, vec!["openai.com"]);
        assert_eq!(cl.domain_keywords, vec!["chatgpt"]);
        assert_eq!(cl.ip_cidrs.len(), 1);
        assert_eq!(cl.src_ip_cidrs.len(), 1);
        assert_eq!(cl.ports, vec![443]);
        assert_eq!(cl.port_ranges, vec![(8000, 8080)]);
        assert_eq!(cl.process_names, vec!["curl"]);
        assert_eq!(cl.networks, vec!["udp"]);

        // Size limit enforcement
        let err =
            RuleSetData::parse_by_format_limited(RuleSetFormat::PlainDomain, b"a.com\nb.com\n", 4)
                .unwrap_err();
        assert!(err.to_string().contains("exceeds safety limit"));
    }

    fn uvarint(mut v: u64) -> Vec<u8> {
        let mut out = Vec::new();
        while v >= 0x80 {
            out.push((v as u8 & 0x7f) | 0x80);
            v >>= 7;
        }
        out.push(v as u8);
        out
    }

    fn pack_srs(raw: &[u8]) -> Vec<u8> {
        let mut enc = ZlibEncoder::new(Vec::new(), Compression::default());
        enc.write_all(raw).unwrap();
        let mut srs = b"SRS".to_vec();
        srs.push(1);
        srs.extend_from_slice(&enc.finish().unwrap());
        srs
    }

    #[test]
    fn crafted_srs_huge_counts_are_rejected_without_panic_or_oom() {
        for count in [1u64 << 60, 100_000_000_000_000, u64::MAX] {
            // IPSet range count.
            let mut raw = vec![1u8, 0x00, 0x06, 1];
            raw.extend_from_slice(&count.to_be_bytes());
            assert!(parse_srs_binary(&pack_srs(&raw)).is_err());

            // String list count (ruleItemDomainRegex).
            let mut raw = vec![1u8, 0x00, 0x04];
            raw.extend(uvarint(count));
            assert!(parse_srs_binary(&pack_srs(&raw)).is_err());

            // LOUDS leaves array count.
            let mut raw = vec![1u8, 0x00, 0x02, 0];
            raw.extend(uvarint(count));
            assert!(parse_srs_binary(&pack_srs(&raw)).is_err());

            // LOUDS label bitmap count.
            let mut raw = vec![1u8, 0x00, 0x02, 0, 0];
            raw.extend(uvarint(count));
            assert!(parse_srs_binary(&pack_srs(&raw)).is_err());
        }
    }

    #[test]
    fn srs_ip_set_expansion_is_capped() {
        // Each IPv6 range ::x:1 - ::x:ffff:ffff:ffff:fffe expands to >100 CIDRs.
        let ranges = MAX_SRS_EXPANDED_CIDRS / 100 + 1_000;
        let mut raw = vec![1u8, 0x00, 0x06, 1];
        raw.extend_from_slice(&(ranges as u64).to_be_bytes());
        for i in 0..ranges as u32 {
            let mut from = [0u8; 16];
            from[0] = 0x20;
            from[1] = 0x01;
            from[2..6].copy_from_slice(&i.to_be_bytes());
            from[15] = 1;
            let mut to = from;
            to[6..16].fill(0xff);
            to[15] = 0xfe;
            raw.push(16);
            raw.extend_from_slice(&from);
            raw.push(16);
            raw.extend_from_slice(&to);
        }
        raw.extend_from_slice(&[0xFF, 0x00]);
        let err = parse_srs_binary(&pack_srs(&raw)).unwrap_err();
        assert!(err.to_string().contains("expands to more than"), "{err}");
    }

    #[test]
    fn srs_ip_set_valid_small_range_still_parses() {
        let mut raw = vec![1u8, 0x00, 0x06, 1];
        raw.extend_from_slice(&1u64.to_be_bytes());
        raw.extend_from_slice(&[4, 10, 0, 0, 0, 4, 10, 0, 0, 255]);
        raw.extend_from_slice(&[0xFF, 0x00]);
        let parsed = parse_srs_binary(&pack_srs(&raw)).unwrap();
        assert_eq!(parsed.ip_cidrs.len(), 1);
    }
}
