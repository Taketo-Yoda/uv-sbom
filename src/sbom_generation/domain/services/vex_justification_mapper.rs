//! VEX justification mapping (#1409, parent #1247).
//!
//! Maps the free-text `reason` of a [`CveIgnoreRule`] to a VEX analysis: an
//! analysis state, an optional justification category, and a free-text detail.
//! The categories follow the CycloneDX 1.6 `analysis.state` and
//! `analysis.justification` vocabularies, but this module is format-neutral:
//! turning the enums into wire tokens is the formatter's job.
//!
//! Matching is case-insensitive substring matching on a normalized reason
//! (lowercased, with `_` and `-` read as spaces, so `code_not_present` and
//! `false-positive` match too). Rules are checked in order and the first match
//! wins; more specific rules come before generic ones. There is no natural-language
//! processing, so a keyword inside an unrelated phrase (e.g. "not present" inside
//! "not presently exploitable") can still match, and negated phrasing such as
//! "no mitigation available" still selects the category it names. Only
//! "false positive" has a negation guard. The original reason is always kept as
//! the analysis detail, so a reader can check the category against it.
//!
//! The mapper only ever produces [`VexAnalysisState::NotAffected`] or
//! [`VexAnalysisState::FalsePositive`]: a suppressed CVE described as
//! "exploitable" contradicts itself, and words such as "fixed" or "triage" are too
//! ambiguous to change the state. The other states exist for later consumers.
//!
//! Pure domain logic: no I/O and no serde.
//!
//! [`CveIgnoreRule`]: crate::sbom_generation::domain::cve_ignore_rule::CveIgnoreRule

/// The exploitability state of a vulnerability in a VEX statement.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VexAnalysisState {
    NotAffected,
    Exploitable,
    InTriage,
    FalsePositive,
    Resolved,
}

/// Why a vulnerability does not affect the product (only meaningful with
/// [`VexAnalysisState::NotAffected`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VexJustification {
    CodeNotPresent,
    CodeNotReachable,
    RequiresConfiguration,
    RequiresDependency,
    RequiresEnvironment,
    ProtectedByCompiler,
    ProtectedAtRuntime,
    ProtectedAtPerimeter,
    ProtectedByMitigatingControl,
}

/// The VEX analysis derived from one suppression reason.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VexAnalysis {
    pub state: VexAnalysisState,
    /// Set only when `state` is [`VexAnalysisState::NotAffected`] and a keyword matched.
    pub justification: Option<VexJustification>,
    /// The trimmed original reason, when it is non-empty. Kept even when a keyword
    /// matched, because the category alone loses the team's rationale.
    pub detail: Option<String>,
}

/// Phrases that negate "false positive" and so must not select that state.
const FALSE_POSITIVE_NEGATIONS: &[&str] = &["not a false positive", "not false positive"];

const FALSE_POSITIVE_KEYWORDS: &[&str] = &["false positive"];

/// One justification rule: the keywords that select a category.
struct JustificationRule {
    /// Matched as substrings of the normalized reason.
    substrings: &'static [&'static str],
    /// Matched only as whole words (so "waf" does not match "wafer").
    whole_words: &'static [&'static str],
    justification: VexJustification,
}

impl JustificationRule {
    const fn new(substrings: &'static [&'static str], justification: VexJustification) -> Self {
        Self {
            substrings,
            whole_words: &[],
            justification,
        }
    }

    fn matches(&self, normalized: &str) -> bool {
        contains_any(normalized, self.substrings)
            || self
                .whole_words
                .iter()
                .any(|word| contains_word(normalized, word))
    }
}

/// Justification rules, checked in order; the first match wins.
///
/// A WAF maps to [`VexJustification::ProtectedAtPerimeter`] rather than
/// [`VexJustification::ProtectedByMitigatingControl`]: a WAF is a network edge
/// control, which is what the perimeter category describes. The perimeter rule is
/// checked first, so "mitigated by WAF" is a perimeter protection too.
const JUSTIFICATION_RULES: &[JustificationRule] = &[
    JustificationRule::new(
        &[
            "code not present",
            "not present",
            "not included",
            "not installed",
        ],
        VexJustification::CodeNotPresent,
    ),
    JustificationRule::new(
        &[
            "code not reachable",
            "not reachable",
            "unreachable",
            "never called",
            "not called",
            "not invoked",
        ],
        VexJustification::CodeNotReachable,
    ),
    JustificationRule::new(
        &[
            "requires configuration",
            "non default configuration",
            "not configured",
        ],
        VexJustification::RequiresConfiguration,
    ),
    JustificationRule::new(
        &["requires dependency"],
        VexJustification::RequiresDependency,
    ),
    JustificationRule::new(
        &["requires environment"],
        VexJustification::RequiresEnvironment,
    ),
    JustificationRule::new(
        &["protected by compiler"],
        VexJustification::ProtectedByCompiler,
    ),
    JustificationRule::new(
        &["protected at runtime", "runtime protection"],
        VexJustification::ProtectedAtRuntime,
    ),
    JustificationRule {
        substrings: &[
            "protected at perimeter",
            "web application firewall",
            "firewall",
            "perimeter",
        ],
        whole_words: &["waf"],
        justification: VexJustification::ProtectedAtPerimeter,
    },
    JustificationRule::new(
        &[
            "protected by mitigating control",
            "mitigating control",
            "mitigated by",
            "mitigation",
            "compensating control",
        ],
        VexJustification::ProtectedByMitigatingControl,
    ),
];

/// Maps a suppression reason to a VEX analysis.
///
/// - `None` or a blank reason: `NotAffected`, no justification, no detail.
/// - A "false positive" reason: `FalsePositive`, no justification.
/// - A reason matching a justification keyword: `NotAffected` with that category.
/// - Any other reason: `NotAffected`, no justification.
///
/// Whenever the reason is non-empty, `detail` holds it trimmed.
pub fn map_reason(reason: Option<&str>) -> VexAnalysis {
    let detail = reason
        .map(str::trim)
        .filter(|r| !r.is_empty())
        .map(str::to_string);

    let Some(text) = detail.as_deref() else {
        return VexAnalysis {
            state: VexAnalysisState::NotAffected,
            justification: None,
            detail: None,
        };
    };

    let normalized = normalize(text);

    if is_false_positive(&normalized) {
        return VexAnalysis {
            state: VexAnalysisState::FalsePositive,
            justification: None,
            detail,
        };
    }

    VexAnalysis {
        state: VexAnalysisState::NotAffected,
        justification: match_justification(&normalized),
        detail,
    }
}

fn normalize(text: &str) -> String {
    text.to_lowercase()
        .chars()
        .map(|c| if c == '_' || c == '-' { ' ' } else { c })
        .collect()
}

fn is_false_positive(normalized: &str) -> bool {
    !contains_any(normalized, FALSE_POSITIVE_NEGATIONS)
        && contains_any(normalized, FALSE_POSITIVE_KEYWORDS)
}

fn match_justification(normalized: &str) -> Option<VexJustification> {
    JUSTIFICATION_RULES
        .iter()
        .find(|rule| rule.matches(normalized))
        .map(|rule| rule.justification)
}

fn contains_any(haystack: &str, needles: &[&str]) -> bool {
    needles.iter().any(|needle| haystack.contains(needle))
}

/// Whether `word` occurs in `haystack` with no ASCII alphanumeric character
/// directly before or after it.
fn contains_word(haystack: &str, word: &str) -> bool {
    haystack.match_indices(word).any(|(start, _)| {
        let end = start + word.len();
        let before_ok = haystack[..start]
            .chars()
            .next_back()
            .is_none_or(|c| !c.is_ascii_alphanumeric());
        let after_ok = haystack[end..]
            .chars()
            .next()
            .is_none_or(|c| !c.is_ascii_alphanumeric());
        before_ok && after_ok
    })
}

#[cfg(test)]
mod tests {
    use super::VexAnalysisState::{FalsePositive, NotAffected};
    use super::VexJustification::*;
    use super::*;

    fn justification_of(reason: &str) -> Option<VexJustification> {
        map_reason(Some(reason)).justification
    }

    #[test]
    fn test_none_reason_is_not_affected_without_detail() {
        assert_eq!(
            map_reason(None),
            VexAnalysis {
                state: NotAffected,
                justification: None,
                detail: None,
            }
        );
    }

    #[test]
    fn test_blank_reason_has_no_detail() {
        let analysis = map_reason(Some("   "));
        assert_eq!(analysis.state, NotAffected);
        assert_eq!(analysis.justification, None);
        assert_eq!(analysis.detail, None);
    }

    #[test]
    fn test_unmatched_reason_falls_back_with_full_detail() {
        assert_eq!(
            map_reason(Some("  Accepted risk per security review 2026-12  ")),
            VexAnalysis {
                state: NotAffected,
                justification: None,
                detail: Some("Accepted risk per security review 2026-12".to_string()),
            }
        );
    }

    #[test]
    fn test_matched_reason_keeps_full_detail() {
        let analysis = map_reason(Some("Code path not reachable from our API"));
        assert_eq!(analysis.state, NotAffected);
        assert_eq!(analysis.justification, Some(CodeNotReachable));
        assert_eq!(
            analysis.detail.as_deref(),
            Some("Code path not reachable from our API")
        );
    }

    #[test]
    fn test_code_not_present_keywords() {
        assert_eq!(justification_of("code not present"), Some(CodeNotPresent));
        assert_eq!(
            justification_of("The optional extra is not installed"),
            Some(CodeNotPresent)
        );
        assert_eq!(
            justification_of("vulnerable module not included in wheel"),
            Some(CodeNotPresent)
        );
    }

    #[test]
    fn test_code_not_reachable_keywords() {
        assert_eq!(justification_of("NOT Reachable"), Some(CodeNotReachable));
        assert_eq!(justification_of("unreachable code"), Some(CodeNotReachable));
        assert_eq!(
            justification_of("affected function is never called"),
            Some(CodeNotReachable)
        );
        assert_eq!(
            justification_of("parser not invoked"),
            Some(CodeNotReachable)
        );
    }

    #[test]
    fn test_requires_configuration_keywords() {
        assert_eq!(
            justification_of("Requires configuration we do not use"),
            Some(RequiresConfiguration)
        );
        assert_eq!(
            justification_of("only with non-default configuration"),
            Some(RequiresConfiguration)
        );
        assert_eq!(
            justification_of("debug mode not configured"),
            Some(RequiresConfiguration)
        );
    }

    #[test]
    fn test_requires_dependency_and_environment_keywords() {
        assert_eq!(
            justification_of("requires dependency we do not ship"),
            Some(RequiresDependency)
        );
        assert_eq!(
            justification_of("Requires environment: Windows only"),
            Some(RequiresEnvironment)
        );
    }

    #[test]
    fn test_protected_by_compiler_and_runtime_keywords() {
        assert_eq!(
            justification_of("protected by compiler flags"),
            Some(ProtectedByCompiler)
        );
        assert_eq!(
            justification_of("protected at runtime by sandbox"),
            Some(ProtectedAtRuntime)
        );
        assert_eq!(
            justification_of("runtime protection enabled"),
            Some(ProtectedAtRuntime)
        );
    }

    #[test]
    fn test_perimeter_keywords() {
        assert_eq!(justification_of("behind WAF"), Some(ProtectedAtPerimeter));
        assert_eq!(
            justification_of("blocked by web application firewall"),
            Some(ProtectedAtPerimeter)
        );
        assert_eq!(
            justification_of("internal network, perimeter controls"),
            Some(ProtectedAtPerimeter)
        );
    }

    #[test]
    fn test_mitigated_by_waf_is_perimeter() {
        assert_eq!(
            justification_of("mitigated by WAF"),
            Some(ProtectedAtPerimeter)
        );
    }

    #[test]
    fn test_mitigation_keywords() {
        assert_eq!(
            justification_of("mitigated by input validation"),
            Some(ProtectedByMitigatingControl)
        );
        assert_eq!(
            justification_of("compensating control in place"),
            Some(ProtectedByMitigatingControl)
        );
        assert_eq!(
            justification_of("Mitigation: rate limiting"),
            Some(ProtectedByMitigatingControl)
        );
    }

    #[test]
    fn test_waf_matches_only_as_whole_word() {
        assert_eq!(justification_of("wafer library helper"), None);
        assert_eq!(
            justification_of("WAF-protected endpoint"),
            Some(ProtectedAtPerimeter)
        );
    }

    #[test]
    fn test_spec_tokens_match() {
        assert_eq!(justification_of("code_not_present"), Some(CodeNotPresent));
        assert_eq!(
            justification_of("protected_by_mitigating_control"),
            Some(ProtectedByMitigatingControl)
        );
        assert_eq!(
            justification_of("protected_at_perimeter"),
            Some(ProtectedAtPerimeter)
        );
    }

    #[test]
    fn test_false_positive() {
        let analysis = map_reason(Some("False-Positive: wrong package matched"));
        assert_eq!(analysis.state, FalsePositive);
        assert_eq!(analysis.justification, None);
        assert_eq!(
            analysis.detail.as_deref(),
            Some("False-Positive: wrong package matched")
        );
    }

    #[test]
    fn test_negated_false_positive_is_not_false_positive() {
        let analysis = map_reason(Some("not a false positive, but not reachable"));
        assert_eq!(analysis.state, NotAffected);
        assert_eq!(analysis.justification, Some(CodeNotReachable));
    }

    #[test]
    fn test_ambiguous_state_words_fall_back() {
        for reason in ["not exploitable", "fixed upstream", "in triage", "resolved"] {
            let analysis = map_reason(Some(reason));
            assert_eq!(analysis.state, NotAffected, "reason: {reason}");
            assert_eq!(analysis.justification, None, "reason: {reason}");
        }
    }

    #[test]
    fn test_earlier_rule_wins() {
        assert_eq!(
            justification_of("not reachable; mitigated by sandbox"),
            Some(CodeNotReachable)
        );
    }
}
