/// How to handle packages with unknown (None) licenses.
#[derive(Debug, Clone, PartialEq, Default)]
pub enum UnknownLicenseHandling {
    /// Emit a warning but do not fail (default).
    #[default]
    Warn,
    /// Treat as a violation.
    Deny,
    /// Silently allow.
    Allow,
}

/// A case-insensitive glob pattern for matching license identifiers.
#[derive(Debug, Clone)]
pub struct LicensePattern {
    original: String,
    matcher: LicensePatternMatcher,
}

#[derive(Debug, Clone)]
enum LicensePatternMatcher {
    /// Exact match (no wildcards).
    Exact(String),
    /// Prefix match: `MIT*` → starts with "mit".
    Prefix(String),
    /// Suffix match: `*GPL` → ends with "gpl".
    Suffix(String),
    /// Contains match: `*GPL*` → contains "gpl".
    Contains(String),
    /// Multiple wildcards: split into segments between `*`.
    Multiple(Vec<String>),
}

impl LicensePattern {
    pub fn new(pattern: &str) -> Option<Self> {
        let trimmed = pattern.trim();
        if trimmed.is_empty() || trimmed == "*" {
            return None;
        }

        let lower = trimmed.to_lowercase();

        let matcher = if !lower.contains('*') {
            LicensePatternMatcher::Exact(lower)
        } else if let Some(rest) = lower.strip_prefix('*') {
            if let Some(inner) = rest.strip_suffix('*') {
                // *inner* pattern
                if inner.contains('*') {
                    Self::build_multiple(&lower)
                } else {
                    LicensePatternMatcher::Contains(inner.to_string())
                }
            } else if rest.contains('*') {
                Self::build_multiple(&lower)
            } else {
                LicensePatternMatcher::Suffix(rest.to_string())
            }
        } else if let Some(prefix) = lower.strip_suffix('*') {
            if prefix.contains('*') {
                Self::build_multiple(&lower)
            } else {
                LicensePatternMatcher::Prefix(prefix.to_string())
            }
        } else {
            Self::build_multiple(&lower)
        };

        Some(Self {
            original: trimmed.to_string(),
            matcher,
        })
    }

    fn build_multiple(lower: &str) -> LicensePatternMatcher {
        let segments: Vec<String> = lower
            .split('*')
            .filter(|s| !s.is_empty())
            .map(|s| s.to_string())
            .collect();
        LicensePatternMatcher::Multiple(segments)
    }

    /// Returns the original pattern string.
    pub fn as_str(&self) -> &str {
        &self.original
    }

    /// Tests whether `license` matches this pattern (case-insensitive).
    pub fn matches(&self, license: &str) -> bool {
        let lower = license.to_lowercase();
        match &self.matcher {
            LicensePatternMatcher::Exact(val) => lower == *val,
            LicensePatternMatcher::Prefix(prefix) => lower.starts_with(prefix.as_str()),
            LicensePatternMatcher::Suffix(suffix) => lower.ends_with(suffix.as_str()),
            LicensePatternMatcher::Contains(inner) => lower.contains(inner.as_str()),
            LicensePatternMatcher::Multiple(segments) => {
                let mut pos = 0;
                for seg in segments {
                    match lower[pos..].find(seg.as_str()) {
                        Some(idx) => pos += idx + seg.len(),
                        None => return false,
                    }
                }
                true
            }
        }
    }
}

/// A license compliance policy with allow/deny lists and unknown handling.
#[derive(Debug, Clone)]
pub struct LicensePolicy {
    pub allow: Vec<LicensePattern>,
    pub deny: Vec<LicensePattern>,
    pub unknown: UnknownLicenseHandling,
}

/// Splits an SPDX-style license expression into OR branches, each containing
/// AND components. Tokens are separated by whitespace or parentheses; `AND`
/// and `OR` are recognized case-insensitively. Multi-word license names such
/// as `MIT License` stay together as one component.
pub fn spdx_license_groups(expression: &str) -> Vec<Vec<String>> {
    let mut groups: Vec<Vec<String>> = vec![Vec::new()];
    let mut phrase: Vec<&str> = Vec::new();

    for token in expression
        .split(|c: char| c.is_whitespace() || c == '(' || c == ')')
        .filter(|token| !token.is_empty())
    {
        if token.eq_ignore_ascii_case("AND") {
            if !phrase.is_empty() {
                if let Some(group) = groups.last_mut() {
                    group.push(phrase.join(" "));
                }
                phrase.clear();
            }
        } else if token.eq_ignore_ascii_case("OR") {
            if !phrase.is_empty() {
                if let Some(group) = groups.last_mut() {
                    group.push(phrase.join(" "));
                }
                phrase.clear();
            }
            if groups.last().is_some_and(|group| !group.is_empty()) {
                groups.push(Vec::new());
            }
        } else {
            phrase.push(token);
        }
    }
    if !phrase.is_empty() {
        if let Some(group) = groups.last_mut() {
            group.push(phrase.join(" "));
        }
    }
    groups.retain(|group| !group.is_empty());
    if groups.is_empty() {
        groups.push(vec![expression.to_string()]);
    }
    groups
}

impl LicensePolicy {
    /// Constructs a policy by compiling string patterns.
    ///
    /// Invalid patterns (empty / wildcard-only) are silently skipped here;
    /// config and CLI inputs reject them during validation first.
    pub fn new(allow: &[String], deny: &[String], unknown: UnknownLicenseHandling) -> Self {
        Self {
            allow: allow
                .iter()
                .filter_map(|p| LicensePattern::new(p))
                .collect(),
            deny: deny.iter().filter_map(|p| LicensePattern::new(p)).collect(),
            unknown,
        }
    }

    /// Returns the first deny pattern that matches any component of `license`.
    /// Compound SPDX expressions are decomposed, and a deny match on any
    /// component is a violation.
    pub fn matches_deny(&self, license: &str) -> Option<&LicensePattern> {
        let groups = spdx_license_groups(license);
        self.deny.iter().find(|pattern| {
            groups
                .iter()
                .flatten()
                .any(|component| pattern.matches(component))
        })
    }

    /// Returns true when `license` satisfies the allow list.
    ///
    /// An empty allow list allows everything. For a compound expression, an
    /// OR branch is allowed when all of its AND components match an allow
    /// pattern; the expression is allowed if any OR branch is allowed.
    pub fn allows(&self, license: &str) -> bool {
        if self.allow.is_empty() {
            return true;
        }
        let groups = spdx_license_groups(license);
        groups.iter().any(|group| {
            group
                .iter()
                .all(|component| self.allow.iter().any(|pattern| pattern.matches(component)))
        })
    }
}

/// Reason a package violated the policy.
#[derive(Debug, Clone, PartialEq)]
pub enum ViolationReason {
    /// License matched a deny pattern.
    Denied,
    /// License did not match any allow pattern.
    NotAllowed,
    /// License is unknown and the policy denies unknowns.
    UnknownLicense,
}

impl ViolationReason {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Denied => "Denied by policy",
            Self::NotAllowed => "Not in allow list",
            Self::UnknownLicense => "Unknown license",
        }
    }
}

/// A single package that violates the license policy.
#[derive(Debug, Clone)]
pub struct LicenseViolation {
    pub package_name: String,
    pub package_version: String,
    pub license: Option<String>,
    pub reason: ViolationReason,
    pub matched_pattern: Option<String>,
}

/// A package whose license is unknown, handled as a warning.
#[derive(Debug, Clone)]
pub struct LicenseWarning {
    pub package_name: String,
    pub package_version: String,
}

/// Result of a license compliance check.
#[derive(Debug, Clone)]
pub struct LicenseComplianceResult {
    pub violations: Vec<LicenseViolation>,
    pub warnings: Vec<LicenseWarning>,
}

impl LicenseComplianceResult {
    pub fn has_violations(&self) -> bool {
        !self.violations.is_empty()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // -- LicensePattern tests --

    #[test]
    fn test_empty_pattern_rejected() {
        assert!(LicensePattern::new("").is_none());
        assert!(LicensePattern::new("  ").is_none());
    }

    #[test]
    fn test_wildcard_only_rejected() {
        assert!(LicensePattern::new("*").is_none());
    }

    #[test]
    fn test_exact_match_case_insensitive() {
        let p = LicensePattern::new("MIT").unwrap();
        assert!(p.matches("MIT"));
        assert!(p.matches("mit"));
        assert!(p.matches("Mit"));
        assert!(!p.matches("MIT-0"));
    }

    #[test]
    fn test_prefix_match() {
        let p = LicensePattern::new("BSD-*").unwrap();
        assert!(p.matches("BSD-2-Clause"));
        assert!(p.matches("BSD-3-Clause"));
        assert!(p.matches("bsd-3-clause"));
        assert!(!p.matches("MIT"));
    }

    #[test]
    fn test_suffix_match() {
        let p = LicensePattern::new("*-only").unwrap();
        assert!(p.matches("GPL-3.0-only"));
        assert!(p.matches("gpl-3.0-only"));
        assert!(!p.matches("GPL-3.0-or-later"));
    }

    #[test]
    fn test_contains_match() {
        let p = LicensePattern::new("*GPL*").unwrap();
        assert!(p.matches("GPL-3.0"));
        assert!(p.matches("LGPL-2.1"));
        assert!(p.matches("AGPL-3.0-only"));
        assert!(!p.matches("MIT"));
    }

    #[test]
    fn test_multiple_wildcards() {
        let p = LicensePattern::new("*GPL*only").unwrap();
        assert!(p.matches("GPL-3.0-only"));
        assert!(p.matches("AGPL-3.0-only"));
        assert!(!p.matches("GPL-3.0-or-later"));
    }

    // -- LicensePolicy tests --

    #[test]
    fn test_spdx_license_groups_keep_multi_word_names() {
        assert_eq!(
            spdx_license_groups("MIT License"),
            vec![vec!["MIT License".to_string()]]
        );
    }

    #[test]
    fn test_spdx_license_groups_split_and_or() {
        assert_eq!(
            spdx_license_groups("MIT AND GPL-3.0-only"),
            vec![vec!["MIT".to_string(), "GPL-3.0-only".to_string()]]
        );
        assert_eq!(
            spdx_license_groups("MIT OR Apache-2.0"),
            vec![vec!["MIT".to_string()], vec!["Apache-2.0".to_string()]]
        );
        assert_eq!(
            spdx_license_groups("(MIT OR Apache-2.0) AND BSD-3-Clause"),
            vec![
                vec!["MIT".to_string()],
                vec!["Apache-2.0".to_string(), "BSD-3-Clause".to_string()]
            ]
        );
    }

    #[test]
    fn test_policy_matches_deny_component() {
        let policy = LicensePolicy::new(&[], &["GPL*".to_string()], UnknownLicenseHandling::Warn);
        assert!(policy.matches_deny("MIT AND GPL-3.0-only").is_some());
        assert!(policy.matches_deny("MIT OR Apache-2.0").is_none());
    }

    #[test]
    fn test_policy_allows_or_and_components() {
        let policy = LicensePolicy::new(
            &["MIT".to_string(), "Apache-2.0".to_string()],
            &[],
            UnknownLicenseHandling::Warn,
        );
        assert!(policy.allows("MIT OR GPL-3.0-only"));
        assert!(policy.allows("MIT AND Apache-2.0"));
        assert!(!policy.allows("MIT AND GPL-3.0-only"));
    }

    #[test]
    fn test_policy_skips_invalid_patterns() {
        let policy = LicensePolicy::new(
            &["MIT".to_string(), "".to_string(), "*".to_string()],
            &[],
            UnknownLicenseHandling::Warn,
        );
        assert_eq!(policy.allow.len(), 1);
    }

    // -- ViolationReason display --

    #[test]
    fn test_violation_reason_as_str() {
        assert_eq!(ViolationReason::Denied.as_str(), "Denied by policy");
        assert_eq!(ViolationReason::NotAllowed.as_str(), "Not in allow list");
        assert_eq!(ViolationReason::UnknownLicense.as_str(), "Unknown license");
    }
}
