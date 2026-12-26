use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use rand::RngCore;
use url::Url;
use x25519_dalek::{PublicKey, StaticSecret};

use crate::error::{RealityError, Result};

pub const MAX_SHORT_ID_LEN: usize = 8;
pub const DEFAULT_MAX_TIME_DIFF_SECS: u64 = 120;
pub const DEFAULT_MAX_FALLBACK_CONNS: usize = 64;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum FingerprintProfile {
    #[default]
    Chrome,
    Firefox,
    Safari,
    Random,
}

impl FingerprintProfile {
    pub fn parse(raw: &str) -> Result<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "" | "chrome" | "chrome131" | "edge" => Ok(Self::Chrome),
            "firefox" | "firefox133" => Ok(Self::Firefox),
            "safari" | "ios" => Ok(Self::Safari),
            "random" | "randomized" => Ok(Self::Random),
            other => Err(RealityError::InvalidConfig(format!(
                "unsupported fingerprint profile '{other}' (expected chrome|firefox|safari|random)"
            ))),
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Chrome => "chrome",
            Self::Firefox => "firefox",
            Self::Safari => "safari",
            Self::Random => "random",
        }
    }

    pub fn resolve_concrete(self) -> Self {
        match self {
            Self::Random => {
                let mut b = [0u8; 1];
                rand::rngs::OsRng.fill_bytes(&mut b);
                match b[0] % 3 {
                    0 => Self::Chrome,
                    1 => Self::Firefox,
                    _ => Self::Safari,
                }
            }
            concrete => concrete,
        }
    }
}

#[derive(Debug, Clone)]
pub struct RealityClientConfig {
    pub server_name: String,
    pub public_key: [u8; 32],
    pub short_id: Vec<u8>,
    pub fingerprint: FingerprintProfile,
    /// Enable RFC 8446 Section 5.4 random TLS inner zero-padding to defeat packet-length analysis.
    pub padding: bool,
    /// Opportunistically offload post-handshake TLS 1.3 data plane to Linux kernel TLS (`tls.ko`).
    pub ktls: bool,
}

#[derive(Debug, Clone)]
pub struct RealityServerConfig {
    /// Fallback target address (host:port, e.g. `www.microsoft.com:443`) for unauthorized/probe traffic.
    pub dest: String,
    pub private_key: [u8; 32],
    /// Allowed SNI hostnames; empty allows any SNI matching `dest` host.
    pub server_names: Vec<String>,
    /// Allowed short IDs (each 0..=8 bytes). Empty list allows only empty short_id `[]`.
    pub short_ids: Vec<Vec<u8>>,
    /// Maximum allowed absolute clock skew in seconds (0 disables timestamp check).
    pub max_time_diff_secs: u64,
    /// Maximum concurrent active-probe fallback connections.
    pub max_fallback_conns: usize,
    /// Enable RFC 8446 Section 5.4 random TLS inner zero-padding on server responses.
    pub padding: bool,
    /// Opportunistically offload post-handshake TLS 1.3 data plane to Linux kernel TLS (`tls.ko`).
    pub ktls: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RealityKeypair {
    pub private_key: [u8; 32],
    pub public_key: [u8; 32],
    pub short_id: [u8; 8],
}

impl RealityKeypair {
    pub fn generate() -> Self {
        let mut priv_bytes = [0u8; 32];
        rand::rngs::OsRng.fill_bytes(&mut priv_bytes);
        let secret = StaticSecret::from(priv_bytes);
        let public = PublicKey::from(&secret);
        let mut short_id = [0u8; 8];
        rand::rngs::OsRng.fill_bytes(&mut short_id);
        Self {
            private_key: secret.to_bytes(),
            public_key: public.to_bytes(),
            short_id,
        }
    }

    pub fn private_key_b64(&self) -> String {
        URL_SAFE_NO_PAD.encode(self.private_key)
    }

    pub fn public_key_b64(&self) -> String {
        URL_SAFE_NO_PAD.encode(self.public_key)
    }

    pub fn short_id_hex(&self) -> String {
        hex::encode(self.short_id)
    }
}

pub fn decode_key_32(raw: &str, field: &str) -> Result<[u8; 32]> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(RealityError::InvalidConfig(format!("missing {field}")));
    }
    let decoded = URL_SAFE_NO_PAD
        .decode(trimmed)
        .or_else(|_| base64::engine::general_purpose::URL_SAFE.decode(trimmed))
        .or_else(|_| base64::engine::general_purpose::STANDARD_NO_PAD.decode(trimmed))
        .or_else(|_| base64::engine::general_purpose::STANDARD.decode(trimmed))
        .or_else(|_| hex::decode(trimmed))
        .map_err(|e| RealityError::InvalidConfig(format!("invalid {field}: {e}")))?;
    decoded.try_into().map_err(|v: Vec<u8>| {
        RealityError::InvalidConfig(format!("{field} must be 32 bytes, got {}", v.len()))
    })
}

pub fn decode_short_id(raw: &str) -> Result<Vec<u8>> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Ok(Vec::new());
    }
    if trimmed.len() % 2 != 0 || trimmed.len() > MAX_SHORT_ID_LEN * 2 {
        return Err(RealityError::InvalidConfig(format!(
            "short_id must be even-length hex <= {} chars, got '{}'",
            MAX_SHORT_ID_LEN * 2,
            trimmed
        )));
    }
    hex::decode(trimmed)
        .map_err(|e| RealityError::InvalidConfig(format!("invalid hex short_id '{trimmed}': {e}")))
}

fn parse_bool_flag(raw: &str, default: bool) -> bool {
    match raw.trim().to_ascii_lowercase().as_str() {
        "0" | "false" | "off" | "no" => false,
        "1" | "true" | "on" | "yes" => true,
        _ => default,
    }
}

impl RealityClientConfig {
    /// Parses `reality://host:443?sni=www.microsoft.com&pbk=<b64url>&sid=<hex>&fp=chrome&pad=1`.
    pub fn from_url(url: &Url) -> Result<Self> {
        if url.scheme() != "reality" {
            return Err(RealityError::InvalidConfig(format!(
                "expected reality:// scheme, got {}",
                url.scheme()
            )));
        }

        let mut sni: Option<String> = None;
        let mut pbk: Option<String> = None;
        let mut sid = String::new();
        let mut fp = FingerprintProfile::Chrome;
        let mut padding = true;
        let mut explicit_pad = false;
        let mut ktls: Option<bool> = None;

        for (k, v) in url.query_pairs() {
            match k.as_ref() {
                "sni" | "server_name" | "servername" => sni = Some(v.into_owned()),
                "pbk" | "public_key" | "publickey" => pbk = Some(v.into_owned()),
                "sid" | "short_id" | "shortid" => sid = v.into_owned(),
                "fp" | "fingerprint" => fp = FingerprintProfile::parse(&v)?,
                "pad" | "padding" => {
                    padding = parse_bool_flag(&v, true);
                    explicit_pad = true;
                }
                "ktls" => ktls = Some(parse_bool_flag(&v, true)),
                _ => {}
            }
        }
        let ktls = ktls.unwrap_or(!(explicit_pad && padding));

        let server_name = sni
            .filter(|s| !s.trim().is_empty())
            .or_else(|| {
                url.host_str()
                    .map(|h| h.trim_matches(|c| c == '[' || c == ']').to_owned())
            })
            .ok_or_else(|| RealityError::InvalidConfig("missing sni".to_owned()))?;
        let public_key = decode_key_32(pbk.as_deref().unwrap_or_default(), "pbk")?;
        let short_id = decode_short_id(&sid)?;

        Ok(Self {
            server_name,
            public_key,
            short_id,
            fingerprint: fp,
            padding,
            ktls,
        })
    }
}

impl RealityServerConfig {
    /// Parses `reality://0.0.0.0:443?dest=www.microsoft.com:443&priv=<b64url>&sni=www.microsoft.com&sids=<hex1>,<hex2>`.
    pub fn from_url(url: &Url) -> Result<Self> {
        if url.scheme() != "reality" {
            return Err(RealityError::InvalidConfig(format!(
                "expected reality:// scheme, got {}",
                url.scheme()
            )));
        }

        let mut dest: Option<String> = None;
        let mut priv_key: Option<String> = None;
        let mut server_names: Vec<String> = Vec::new();
        let mut short_ids: Vec<Vec<u8>> = Vec::new();
        let mut has_sids_param = false;
        let mut max_time_diff_secs = DEFAULT_MAX_TIME_DIFF_SECS;
        let mut max_fallback_conns = DEFAULT_MAX_FALLBACK_CONNS;
        let mut padding = true;
        let mut explicit_pad = false;
        let mut ktls: Option<bool> = None;

        for (k, v) in url.query_pairs() {
            match k.as_ref() {
                "dest" | "target" | "fallback" => dest = Some(v.into_owned()),
                "priv" | "private_key" | "privatekey" | "key" => priv_key = Some(v.into_owned()),
                "sni" | "server_names" | "servernames" => {
                    for part in v.split(',') {
                        let p = part.trim().to_ascii_lowercase();
                        if !p.is_empty() && !server_names.contains(&p) {
                            server_names.push(p);
                        }
                    }
                }
                "sid" | "sids" | "short_id" | "short_ids" => {
                    has_sids_param = true;
                    for part in v.split(',') {
                        let sid = decode_short_id(part)?;
                        if !short_ids.contains(&sid) {
                            short_ids.push(sid);
                        }
                    }
                }
                "max_time_diff" | "maxtimediff" => {
                    max_time_diff_secs = v.trim().parse().map_err(|_| {
                        RealityError::InvalidConfig(format!("invalid max_time_diff '{v}'"))
                    })?;
                }
                "max_fallback" => {
                    max_fallback_conns = v
                        .trim()
                        .parse::<usize>()
                        .ok()
                        .filter(|&n| n > 0)
                        .ok_or_else(|| {
                            RealityError::InvalidConfig(format!("invalid max_fallback '{v}'"))
                        })?;
                }
                "pad" | "padding" => {
                    padding = parse_bool_flag(&v, true);
                    explicit_pad = true;
                }
                "ktls" => ktls = Some(parse_bool_flag(&v, true)),
                _ => {}
            }
        }
        let ktls = ktls.unwrap_or(!(explicit_pad && padding));

        let dest_raw = dest
            .map(|d| d.trim().to_owned())
            .filter(|d| !d.is_empty())
            .ok_or_else(|| {
                RealityError::InvalidConfig("missing dest (e.g. dest=www.microsoft.com:443)".into())
            })?;
        let dest = if dest_raw.contains(':') {
            dest_raw
        } else {
            format!("{dest_raw}:443")
        };

        if server_names.is_empty() {
            // Default allowed SNI to the fallback dest hostname.
            let host = dest
                .rsplit_once(':')
                .map(|(h, _)| h)
                .unwrap_or(&dest)
                .trim_matches(|c| c == '[' || c == ']')
                .to_ascii_lowercase();
            if !host.is_empty() {
                server_names.push(host);
            }
        }

        if !has_sids_param {
            short_ids.push(Vec::new());
        }

        let private_key = decode_key_32(priv_key.as_deref().unwrap_or_default(), "priv")?;

        Ok(Self {
            dest,
            private_key,
            server_names,
            short_ids,
            max_time_diff_secs,
            max_fallback_conns,
            padding,
            ktls,
        })
    }

    pub fn allows_sni(&self, sni: &str) -> bool {
        if self.server_names.is_empty() {
            return true;
        }
        let lower = sni.to_ascii_lowercase();
        self.server_names
            .iter()
            .any(|allowed| allowed == "*" || allowed == &lower)
    }

    pub fn allows_short_id(&self, short_id_8: &[u8; 8]) -> bool {
        self.short_ids.iter().any(|allowed| {
            let mut padded = [0u8; 8];
            padded[..allowed.len()].copy_from_slice(allowed);
            &padded == short_id_8
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn keypair_and_url_roundtrip() {
        let kp = RealityKeypair::generate();
        let c_url: Url = format!(
            "reality://1.2.3.4:443?sni=www.microsoft.com&pbk={}&sid={}&fp=firefox",
            kp.public_key_b64(),
            kp.short_id_hex()
        )
        .parse()
        .unwrap();
        let c = RealityClientConfig::from_url(&c_url).unwrap();
        assert_eq!(c.server_name, "www.microsoft.com");
        assert_eq!(c.public_key, kp.public_key);
        assert_eq!(c.short_id, kp.short_id);
        assert_eq!(c.fingerprint, FingerprintProfile::Firefox);
        assert!(c.padding);

        let s_url: Url = format!(
            "reality://[::]:443?dest=www.microsoft.com:443&priv={}&sids={}",
            kp.private_key_b64(),
            kp.short_id_hex()
        )
        .parse()
        .unwrap();
        let s = RealityServerConfig::from_url(&s_url).unwrap();
        assert_eq!(s.dest, "www.microsoft.com:443");
        assert_eq!(s.private_key, kp.private_key);
        assert!(s.allows_sni("WWW.MICROSOFT.COM"));
        assert!(!s.allows_sni("evil.example"));
        assert!(s.allows_short_id(&kp.short_id));
    }
}
