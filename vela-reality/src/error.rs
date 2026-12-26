use std::io;

use thiserror::Error;

#[derive(Debug, Error)]
pub enum RealityError {
    #[error("invalid REALITY config: {0}")]
    InvalidConfig(String),

    #[error("TLS 1.3 protocol error: {0}")]
    Protocol(String),

    #[error("TLS 1.3 alert received: level={level}, desc={desc}")]
    Alert { level: u8, desc: u8 },

    #[error("REALITY authentication failed: {0}")]
    AuthFailed(String),

    #[error("crypto error: {0}")]
    Crypto(String),

    #[error("I/O error: {0}")]
    Io(#[from] io::Error),
}

pub type Result<T> = std::result::Result<T, RealityError>;
