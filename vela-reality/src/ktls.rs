//! Linux kernel TLS (kTLS) offload for TLS 1.3 REALITY connections (`SOL_TLS` / `tls.ko`).
//!
//! After `connect_reality` or `accept_reality` completes the TLS 1.3 handshake in pure Rust,
//! the derived TLS 1.3 application keys (`AES-128-GCM`, `AES-256-GCM`, or `ChaCha20-Poly1305`)
//! can be installed directly onto the underlying Linux TCP socket via `TCP_ULP = "tls"` and
//! `TLS_TX` / `TLS_RX`. Once active, all encryption, decryption, and TLS 1.3 record framing
//! run inside the kernel without extra userspace crypto or record copies.

use crate::crypto::KtlsCryptoMaterial;

/// Outcome of attempting to attach Linux kTLS to a connected TCP socket.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct KtlsActivation {
    pub tx: bool,
    pub rx: bool,
}

impl KtlsActivation {
    pub fn is_full_duplex(self) -> bool {
        self.tx && self.rx
    }
}

#[cfg(target_os = "linux")]
mod linux {
    use std::{io, mem::size_of, os::fd::RawFd};

    use crate::crypto::{KtlsCryptoMaterial, Tls13CipherSuite};

    use super::KtlsActivation;

    // Linux UAPI constants verified against <linux/tls.h>, <linux/tcp.h>, <sys/socket.h>.
    const SOL_TCP: libc::c_int = libc::IPPROTO_TCP;
    const TCP_ULP: libc::c_int = 31;
    const SOL_TLS: libc::c_int = 282;
    const TLS_TX: libc::c_int = 1;
    const TLS_RX: libc::c_int = 2;

    const TLS_1_3_VERSION: u16 = 0x0304;
    const TLS_CIPHER_AES_GCM_128: u16 = 51;
    const TLS_CIPHER_AES_GCM_256: u16 = 52;
    const TLS_CIPHER_CHACHA20_POLY1305: u16 = 54;

    #[repr(C)]
    struct TlsCryptoInfo {
        version: u16,
        cipher_type: u16,
    }

    #[repr(C)]
    struct Tls12CryptoInfoAesGcm128 {
        info: TlsCryptoInfo,
        iv: [u8; 8],
        key: [u8; 16],
        salt: [u8; 4],
        rec_seq: [u8; 8],
    }

    #[repr(C)]
    struct Tls12CryptoInfoAesGcm256 {
        info: TlsCryptoInfo,
        iv: [u8; 8],
        key: [u8; 32],
        salt: [u8; 4],
        rec_seq: [u8; 8],
    }

    #[repr(C)]
    struct Tls12CryptoInfoChaCha20Poly1305 {
        info: TlsCryptoInfo,
        iv: [u8; 12],
        key: [u8; 32],
        rec_seq: [u8; 8],
    }

    fn setsockopt_raw<T>(
        fd: RawFd,
        level: libc::c_int,
        optname: libc::c_int,
        val: &T,
    ) -> io::Result<()> {
        let rc = unsafe {
            libc::setsockopt(
                fd,
                level,
                optname,
                (val as *const T).cast::<libc::c_void>(),
                size_of::<T>() as libc::socklen_t,
            )
        };
        if rc == 0 {
            Ok(())
        } else {
            Err(io::Error::last_os_error())
        }
    }

    fn install_direction(
        fd: RawFd,
        optname: libc::c_int,
        mat: &KtlsCryptoMaterial,
    ) -> io::Result<()> {
        match mat.suite {
            Tls13CipherSuite::Aes128GcmSha256 => {
                let mut key = [0u8; 16];
                if mat.key.len() != 16 {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidInput,
                        "bad aes128 key len",
                    ));
                }
                key.copy_from_slice(&mat.key);
                let mut salt = [0u8; 4];
                let mut iv = [0u8; 8];
                salt.copy_from_slice(&mat.iv[0..4]);
                iv.copy_from_slice(&mat.iv[4..12]);
                let cfg = Tls12CryptoInfoAesGcm128 {
                    info: TlsCryptoInfo {
                        version: TLS_1_3_VERSION,
                        cipher_type: TLS_CIPHER_AES_GCM_128,
                    },
                    iv,
                    key,
                    salt,
                    rec_seq: mat.seq.to_be_bytes(),
                };
                setsockopt_raw(fd, SOL_TLS, optname, &cfg)
            }
            Tls13CipherSuite::Aes256GcmSha384 => {
                let mut key = [0u8; 32];
                if mat.key.len() != 32 {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidInput,
                        "bad aes256 key len",
                    ));
                }
                key.copy_from_slice(&mat.key);
                let mut salt = [0u8; 4];
                let mut iv = [0u8; 8];
                salt.copy_from_slice(&mat.iv[0..4]);
                iv.copy_from_slice(&mat.iv[4..12]);
                let cfg = Tls12CryptoInfoAesGcm256 {
                    info: TlsCryptoInfo {
                        version: TLS_1_3_VERSION,
                        cipher_type: TLS_CIPHER_AES_GCM_256,
                    },
                    iv,
                    key,
                    salt,
                    rec_seq: mat.seq.to_be_bytes(),
                };
                setsockopt_raw(fd, SOL_TLS, optname, &cfg)
            }
            Tls13CipherSuite::ChaCha20Poly1305Sha256 => {
                let mut key = [0u8; 32];
                if mat.key.len() != 32 {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidInput,
                        "bad chacha20 key len",
                    ));
                }
                key.copy_from_slice(&mat.key);
                let cfg = Tls12CryptoInfoChaCha20Poly1305 {
                    info: TlsCryptoInfo {
                        version: TLS_1_3_VERSION,
                        cipher_type: TLS_CIPHER_CHACHA20_POLY1305,
                    },
                    iv: mat.iv,
                    key,
                    rec_seq: mat.seq.to_be_bytes(),
                };
                setsockopt_raw(fd, SOL_TLS, optname, &cfg)
            }
        }
    }

    pub(crate) fn enable_ktls_on_fd(
        fd: RawFd,
        tx_mat: Option<&KtlsCryptoMaterial>,
        rx_mat: Option<&KtlsCryptoMaterial>,
    ) -> KtlsActivation {
        if tx_mat.is_none() && rx_mat.is_none() {
            return KtlsActivation::default();
        }
        // Attach the kernel "tls" TCP Upper Layer Protocol (auto-loads tls.ko when available).
        let ulp = b"tls\0";
        let rc = unsafe {
            libc::setsockopt(
                fd,
                SOL_TCP,
                TCP_ULP,
                ulp.as_ptr().cast::<libc::c_void>(),
                ulp.len() as libc::socklen_t,
            )
        };
        if rc != 0 {
            let err = io::Error::last_os_error();
            // EEXIST means ULP was already attached; any other error means kernel lacks tls.ko.
            if err.raw_os_error() != Some(libc::EEXIST) {
                tracing::debug!(%err, "Linux kTLS TCP_ULP attach unavailable; staying in userspace TLS 1.3");
                return KtlsActivation::default();
            }
        }

        let mut act = KtlsActivation::default();
        if let Some(mat) = tx_mat {
            match install_direction(fd, TLS_TX, mat) {
                Ok(()) => act.tx = true,
                Err(err) => {
                    tracing::debug!(%err, suite = ?mat.suite, "Linux kTLS TLS_TX setup declined")
                }
            }
        }
        if let Some(mat) = rx_mat {
            match install_direction(fd, TLS_RX, mat) {
                Ok(()) => act.rx = true,
                Err(err) => {
                    tracing::debug!(%err, suite = ?mat.suite, "Linux kTLS TLS_RX setup declined")
                }
            }
        }
        act
    }
}

#[cfg(target_os = "linux")]
pub fn enable_ktls_on_fd(
    fd: std::os::fd::RawFd,
    tx_mat: Option<&KtlsCryptoMaterial>,
    rx_mat: Option<&KtlsCryptoMaterial>,
) -> KtlsActivation {
    linux::enable_ktls_on_fd(fd, tx_mat, rx_mat)
}

#[cfg(not(target_os = "linux"))]
pub fn enable_ktls_on_fd(
    _fd: i32,
    _tx_mat: Option<&KtlsCryptoMaterial>,
    _rx_mat: Option<&KtlsCryptoMaterial>,
) -> KtlsActivation {
    KtlsActivation::default()
}
