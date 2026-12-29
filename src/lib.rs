pub mod ai;
pub mod compiler;
pub mod dns_proxy;
pub mod kernel;
pub mod rules;
pub mod secure_fs;
pub mod self_defense;
pub mod subproc;
pub mod trie;
pub mod validation;

pub use ai::{AiClassification, AiRiskAssessment, DgaClassifier};
pub use compiler::{
    is_developer_exempt, BUILTIN_PHISHING_RULES, BUILTIN_TURKISH_RULES, DEVELOPER_EXEMPT_DOMAINS,
    MIN_ONLINE_RULES,
};
pub use dns_proxy::{
    append_threat_event, evaluate_query, extract_cname_targets, handle_dns_packet_with_upstream,
    write_posture, PostureSnapshot, ThreatEvent, DEFAULT_DNS_PORT,
};
pub use kernel::{KernelFilterStatus, KernelNetfilter};
pub use rules::BlockingLevel;
pub use self_defense::{
    calculate_self_exe_sha256, constant_time_eq, enforce_anti_tamper, SecureBuffer,
};
pub use trie::{DomainTrie, MatchKind, RuleCategory, TrieMatch};
pub use validation::validate_domain;
