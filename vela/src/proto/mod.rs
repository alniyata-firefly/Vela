pub use vela_proto::api;
#[cfg(feature = "web-client")]
pub use vela_proto::web;
pub use vela_proto::{ALL_DESCRIPTOR_BYTES, acl, common, core_config, error, peer_rpc, rpc_types};

#[cfg(feature = "magic-dns")]
pub use vela_proto::magic_dns;

#[cfg(test)]
pub mod tests;

pub mod rpc;
pub mod utils;
