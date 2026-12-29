//! Reversed-label domain trie with exact/wildcard rules and whitelist overrides.
//! Contains zero `unsafe` code.

use serde::{Deserialize, Serialize};
use std::collections::HashMap;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum RuleCategory {
    Ads,
    Telemetry,
    Malware,
    Social,
    Popups,
    Turkish,
    Phishing,
    Custom,
}

impl RuleCategory {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Ads => "ads",
            Self::Telemetry => "telemetry",
            Self::Malware => "malware",
            Self::Social => "social",
            Self::Popups => "popups",
            Self::Turkish => "turkish",
            Self::Phishing => "phishing",
            Self::Custom => "custom",
        }
    }

    pub fn from_label(label: &str) -> Self {
        match label.trim().to_ascii_lowercase().as_str() {
            "ads" => Self::Ads,
            "telemetry" => Self::Telemetry,
            "malware" => Self::Malware,
            "social" => Self::Social,
            "popups" | "popup" => Self::Popups,
            "turkish" | "tr" => Self::Turkish,
            "phishing" | "phish" => Self::Phishing,
            _ => Self::Custom,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MatchKind {
    Exact,
    Wildcard,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TrieMatch {
    pub category: RuleCategory,
    pub kind: MatchKind,
}

#[derive(Debug, Default)]
struct TrieNode {
    children: HashMap<String, TrieNode>,
    exact: Option<RuleCategory>,
    wildcard: Option<RuleCategory>,
}

/// Label-reversed DNS domain trie (`com` -> `example` -> `ads`).
/// Label-level edges avoid substring/suffix collision false positives such as
/// `evilexample.com` matching `example.com`.
#[derive(Debug, Default)]
pub struct DomainTrie {
    root: TrieNode,
    entries: usize,
}

impl DomainTrie {
    pub fn new() -> Self {
        Self::default()
    }

    fn normalize_domain(raw: &str) -> Option<String> {
        let trimmed = raw.trim().trim_end_matches('.');
        let stripped = trimmed.strip_prefix("*.").unwrap_or(trimmed);
        if stripped.is_empty() || stripped.len() > 253 {
            return None;
        }
        let lower = stripped.to_ascii_lowercase();
        if lower.split('.').any(|label| label.is_empty()) {
            return None;
        }
        Some(lower)
    }

    /// Inserts an exact domain match (does not match subdomains).
    pub fn insert_exact(&mut self, domain: &str, category: RuleCategory) -> bool {
        let Some(norm) = Self::normalize_domain(domain) else {
            return false;
        };
        let mut node = &mut self.root;
        for label in norm.rsplit('.') {
            node = node.children.entry(label.to_string()).or_default();
        }
        if node.exact.is_none() {
            self.entries += 1;
        }
        node.exact = Some(category);
        true
    }

    /// Inserts a wildcard match covering the domain itself and all its subdomains.
    pub fn insert_wildcard(&mut self, domain: &str, category: RuleCategory) -> bool {
        let Some(norm) = Self::normalize_domain(domain) else {
            return false;
        };
        let mut node = &mut self.root;
        for label in norm.rsplit('.') {
            node = node.children.entry(label.to_string()).or_default();
        }
        if node.wildcard.is_none() {
            self.entries += 1;
        }
        node.wildcard = Some(category);
        true
    }

    /// Looks up a domain, preferring an exact match on the full name over any
    /// ancestor wildcard match (deepest wildcard wins if no exact match exists).
    pub fn lookup(&self, domain: &str) -> Option<TrieMatch> {
        let norm = Self::normalize_domain(domain)?;
        let mut node = &self.root;
        let mut best_wildcard: Option<RuleCategory> = None;

        for label in norm.rsplit('.') {
            let Some(next) = node.children.get(label) else {
                return best_wildcard.map(|category| TrieMatch {
                    category,
                    kind: MatchKind::Wildcard,
                });
            };
            node = next;
            if let Some(cat) = node.wildcard {
                best_wildcard = Some(cat);
            }
        }

        if let Some(category) = node.exact {
            return Some(TrieMatch {
                category,
                kind: MatchKind::Exact,
            });
        }
        best_wildcard.map(|category| TrieMatch {
            category,
            kind: MatchKind::Wildcard,
        })
    }

    /// Looks up a domain in this block trie while honoring whitelist overrides in `allow_trie`.
    pub fn lookup_with_allow(&self, domain: &str, allow_trie: &DomainTrie) -> Option<TrieMatch> {
        if allow_trie.lookup(domain).is_some() {
            return None;
        }
        self.lookup(domain)
    }

    pub fn len(&self) -> usize {
        self.entries
    }

    pub fn is_empty(&self) -> bool {
        self.entries == 0
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn exact_and_wildcard_matching() {
        let mut trie = DomainTrie::new();
        assert!(trie.insert_exact("exact.example.com", RuleCategory::Ads));
        assert!(trie.insert_wildcard("doubleclick.net", RuleCategory::Ads));
        assert!(trie.insert_wildcard("*.tracker.org", RuleCategory::Telemetry));
        assert_eq!(trie.len(), 3);

        let m_exact = trie.lookup("exact.example.com").unwrap();
        assert_eq!(m_exact.kind, MatchKind::Exact);
        assert_eq!(m_exact.category, RuleCategory::Ads);
        assert!(trie.lookup("sub.exact.example.com").is_none());

        let m_wild_root = trie.lookup("DOUBLECLICK.NET.").unwrap();
        assert_eq!(m_wild_root.kind, MatchKind::Wildcard);
        assert!(trie.lookup("stats.g.doubleclick.net").is_some());
        assert!(trie.lookup("evildoubleclick.net").is_none());

        assert_eq!(
            trie.lookup("a.b.tracker.org").map(|m| m.category),
            Some(RuleCategory::Telemetry)
        );
    }

    #[test]
    fn whitelist_overrides_block() {
        let mut block = DomainTrie::new();
        let mut allow = DomainTrie::new();
        block.insert_wildcard("ads.example.com", RuleCategory::Ads);
        block.insert_wildcard("example.org", RuleCategory::Turkish);
        allow.insert_exact("ok.ads.example.com", RuleCategory::Custom);
        allow.insert_wildcard("example.org", RuleCategory::Custom);

        assert!(block
            .lookup_with_allow("bad.ads.example.com", &allow)
            .is_some());
        assert!(block
            .lookup_with_allow("ok.ads.example.com", &allow)
            .is_none());
        assert!(block.lookup_with_allow("sub.example.org", &allow).is_none());
    }

    #[test]
    fn category_roundtrip_and_invalid_inputs() {
        assert_eq!(RuleCategory::from_label("turkish"), RuleCategory::Turkish);
        assert_eq!(RuleCategory::from_label("phishing"), RuleCategory::Phishing);
        assert_eq!(RuleCategory::from_label("unknown"), RuleCategory::Custom);
        assert_eq!(RuleCategory::Phishing.as_str(), "phishing");

        let mut trie = DomainTrie::new();
        assert!(!trie.insert_exact("", RuleCategory::Ads));
        assert!(!trie.insert_wildcard("bad..domain.com", RuleCategory::Ads));
        assert!(trie.is_empty());
    }
}
