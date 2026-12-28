//! VEX document generation use case (#1410, parent #1247).
//!
//! Collects `ignore_cves` and baseline suppressions into a [`VexDocument`]
//! ready for formatting. The use case is format-neutral: the CycloneDX VEX
//! JSON formatter (#1411) maps the read model to wire tokens.

use std::collections::HashSet;

use crate::application::read_models::vex::{VexDocument, VexStatement, VexStatementSource};
use crate::sbom_generation::domain::baseline::{BaselineEntry, VulnerabilityBaseline};
use crate::sbom_generation::domain::cve_ignore_rule::CveIgnoreRule;
use crate::sbom_generation::domain::services::vex_justification_mapper::{self, VexAnalysisState};

/// Inputs for VEX document generation.
pub struct VexInput {
    /// CVE ignore rules from the config file.
    pub ignore_cves: Vec<CveIgnoreRule>,
    /// Baseline suppression data, if `--baseline` was provided.
    pub baseline: Option<VulnerabilityBaseline>,
    /// Reference to the SBOM this VEX applies to.
    pub bom_ref: Option<String>,
    /// Tool version string (e.g. from `env!("CARGO_PKG_VERSION")`).
    pub tool_version: String,
    /// ISO 8601 timestamp of generation.
    pub timestamp: String,
}

/// Generates a VEX document from suppression data.
///
/// Pure orchestration: no I/O, no port dependencies. The use case merges
/// `ignore_cves` and baseline entries, deduplicating when a CVE ID appears
/// in both sources (the `ignore_cves` entry takes precedence because it
/// carries a reason/justification).
pub struct GenerateVexUseCase;

impl Default for GenerateVexUseCase {
    fn default() -> Self {
        Self
    }
}

impl GenerateVexUseCase {
    pub fn new() -> Self {
        Self
    }

    pub fn execute(&self, input: VexInput) -> VexDocument {
        let mut statements = Vec::new();
        let mut seen_ids: HashSet<String> = HashSet::new();

        for rule in &input.ignore_cves {
            let analysis = vex_justification_mapper::map_reason(rule.reason());
            statements.push(VexStatement {
                vulnerability_id: rule.id.clone(),
                affected_package: None,
                affected_version: None,
                state: analysis.state,
                justification: analysis.justification,
                detail: analysis.detail,
                source: VexStatementSource::IgnoreCves,
            });
            seen_ids.insert(rule.id.clone());
        }

        if let Some(baseline) = &input.baseline {
            for entry in baseline.entries() {
                if seen_ids.contains(&entry.id) {
                    continue;
                }
                statements.push(Self::baseline_statement(entry));
                seen_ids.insert(entry.id.clone());
            }
        }

        VexDocument {
            tool_name: "uv-sbom".to_string(),
            tool_version: input.tool_version,
            timestamp: input.timestamp,
            bom_ref: input.bom_ref,
            statements,
        }
    }

    fn baseline_statement(entry: &BaselineEntry) -> VexStatement {
        VexStatement {
            vulnerability_id: entry.id.clone(),
            affected_package: Some(entry.package.clone()),
            affected_version: Some(entry.version.clone()),
            state: VexAnalysisState::NotAffected,
            justification: None,
            detail: None,
            source: VexStatementSource::Baseline,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sbom_generation::domain::services::vex_justification_mapper::VexJustification;

    fn make_input(
        ignore_cves: Vec<CveIgnoreRule>,
        baseline: Option<VulnerabilityBaseline>,
    ) -> VexInput {
        VexInput {
            ignore_cves,
            baseline,
            bom_ref: Some("urn:uuid:test".to_string()),
            tool_version: "0.1.0".to_string(),
            timestamp: "2026-12-28T00:00:00Z".to_string(),
        }
    }

    fn rule(id: &str, reason: Option<&str>) -> CveIgnoreRule {
        CveIgnoreRule {
            id: id.to_string(),
            reason: reason.map(str::to_string),
        }
    }

    fn baseline_entry(pkg: &str, ver: &str, id: &str) -> BaselineEntry {
        BaselineEntry {
            package: pkg.to_string(),
            version: ver.to_string(),
            id: id.to_string(),
        }
    }

    #[test]
    fn test_empty_input_produces_empty_document() {
        let uc = GenerateVexUseCase::new();
        let doc = uc.execute(make_input(vec![], None));
        assert!(doc.is_empty());
        assert_eq!(doc.tool_name, "uv-sbom");
        assert_eq!(doc.bom_ref.as_deref(), Some("urn:uuid:test"));
    }

    #[test]
    fn test_ignore_cves_only() {
        let uc = GenerateVexUseCase::new();
        let doc = uc.execute(make_input(
            vec![
                rule("CVE-2024-001", Some("code not reachable")),
                rule("CVE-2024-002", None),
            ],
            None,
        ));
        assert_eq!(doc.statement_count(), 2);

        let s0 = &doc.statements[0];
        assert_eq!(s0.vulnerability_id, "CVE-2024-001");
        assert_eq!(s0.state, VexAnalysisState::NotAffected);
        assert_eq!(s0.justification, Some(VexJustification::CodeNotReachable));
        assert_eq!(s0.detail.as_deref(), Some("code not reachable"));
        assert_eq!(s0.source, VexStatementSource::IgnoreCves);
        assert!(s0.affected_package.is_none());

        let s1 = &doc.statements[1];
        assert_eq!(s1.vulnerability_id, "CVE-2024-002");
        assert_eq!(s1.state, VexAnalysisState::NotAffected);
        assert_eq!(s1.justification, None);
        assert_eq!(s1.detail, None);
    }

    #[test]
    fn test_baseline_only() {
        let baseline = VulnerabilityBaseline::from_entries(vec![
            baseline_entry("requests", "2.31.0", "CVE-2024-010"),
            baseline_entry("flask", "2.3.0", "CVE-2024-011"),
        ]);
        let uc = GenerateVexUseCase::new();
        let doc = uc.execute(make_input(vec![], Some(baseline)));
        assert_eq!(doc.statement_count(), 2);

        for stmt in &doc.statements {
            assert_eq!(stmt.state, VexAnalysisState::NotAffected);
            assert_eq!(stmt.justification, None);
            assert_eq!(stmt.detail, None);
            assert_eq!(stmt.source, VexStatementSource::Baseline);
            assert!(stmt.affected_package.is_some());
            assert!(stmt.affected_version.is_some());
        }
    }

    #[test]
    fn test_mixed_sources_deduplicates_with_ignore_cves_precedence() {
        let baseline = VulnerabilityBaseline::from_entries(vec![
            baseline_entry("requests", "2.31.0", "CVE-2024-001"),
            baseline_entry("flask", "2.3.0", "CVE-2024-002"),
        ]);
        let uc = GenerateVexUseCase::new();
        let doc = uc.execute(make_input(
            vec![rule("CVE-2024-001", Some("false positive"))],
            Some(baseline),
        ));

        assert_eq!(doc.statement_count(), 2);

        let s0 = &doc.statements[0];
        assert_eq!(s0.vulnerability_id, "CVE-2024-001");
        assert_eq!(s0.source, VexStatementSource::IgnoreCves);
        assert_eq!(s0.state, VexAnalysisState::FalsePositive);

        let s1 = &doc.statements[1];
        assert_eq!(s1.vulnerability_id, "CVE-2024-002");
        assert_eq!(s1.source, VexStatementSource::Baseline);
    }

    #[test]
    fn test_baseline_entries_with_same_cve_different_packages_deduplicate() {
        let baseline = VulnerabilityBaseline::from_entries(vec![
            baseline_entry("pkg-a", "1.0.0", "CVE-2024-001"),
            baseline_entry("pkg-b", "2.0.0", "CVE-2024-001"),
        ]);
        let uc = GenerateVexUseCase::new();
        let doc = uc.execute(make_input(vec![], Some(baseline)));

        // baseline.entries() returns sorted, deterministic order; the second
        // entry with the same CVE ID is deduplicated.
        assert_eq!(doc.statement_count(), 1);
        assert_eq!(doc.statements[0].vulnerability_id, "CVE-2024-001");
    }

    #[test]
    fn test_ignore_cves_with_false_positive_reason() {
        let uc = GenerateVexUseCase::new();
        let doc = uc.execute(make_input(
            vec![rule("CVE-2024-099", Some("False positive: wrong CPE"))],
            None,
        ));
        assert_eq!(doc.statement_count(), 1);
        let stmt = &doc.statements[0];
        assert_eq!(stmt.state, VexAnalysisState::FalsePositive);
        assert_eq!(stmt.justification, None);
        assert_eq!(stmt.detail.as_deref(), Some("False positive: wrong CPE"));
    }

    #[test]
    fn test_no_bom_ref() {
        let input = VexInput {
            ignore_cves: vec![],
            baseline: None,
            bom_ref: None,
            tool_version: "0.1.0".to_string(),
            timestamp: "2026-12-28T00:00:00Z".to_string(),
        };
        let uc = GenerateVexUseCase::new();
        let doc = uc.execute(input);
        assert!(doc.bom_ref.is_none());
    }
}
