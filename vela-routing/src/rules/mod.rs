//! Rule matching engine and sing-box `.srs` / plain-text rule-set loaders.

pub mod matcher;
pub mod srs;

pub use matcher::{BuiltinBypassContext, CompiledRuleEngine, CompiledRuleSet, RuleMatchResult};
pub use srs::{
    RuleSetData, parse_plain_cidr_ruleset, parse_plain_domain_ruleset, parse_srs_binary,
    verify_sha256,
};
