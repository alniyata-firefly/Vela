//! Rule matching engine and sing-box `.srs` / plain-text rule-set loaders.

pub mod binary_fuse;
pub mod matcher;
pub mod poptrie;
pub mod srs;

pub use binary_fuse::BinaryFuse16;
pub use matcher::{
    BpfIpPolicyPlan, BuiltinBypassContext, CompiledRuleEngine, CompiledRuleSet, IpOffloadRule,
    RouteEvalOptions, RuleMatchResult,
};
pub use poptrie::PoptrieV4;
pub use srs::{
    DEFAULT_MAX_RULESET_BYTES, RuleSetData, parse_clash_yaml_cidr_ruleset,
    parse_clash_yaml_classical_ruleset, parse_clash_yaml_domain_ruleset, parse_plain_cidr_ruleset,
    parse_plain_classical_ruleset, parse_plain_domain_ruleset, parse_srs_binary, verify_sha256,
    wildcard_domain_to_regex,
};
