use crate::application::read_models::SbomReadModel;
use crate::i18n::Messages;

/// Renders the executive summary section
pub(in super::super) fn render(
    messages: &'static Messages,
    output: &mut String,
    model: &SbomReadModel,
) {
    let components = &model.components;
    let vulnerabilities = model.vulnerabilities.as_ref();
    let license_compliance = model.license_compliance.as_ref();
    let abandoned_packages = model.abandoned_packages.as_ref();
    let yanked_packages = model.yanked_packages.as_ref();
    let fresh_releases = model.fresh_releases.as_ref();
    let group_filter = &model.applied_group_filter;
    // Notes for disabled checks. Collected here and written after the last row:
    // a non-row line inside the table ends it, and later rows render as text.
    let mut skip_notes: Vec<&'static str> = Vec::new();
    output.push_str(messages.section_summary);
    output.push_str("\n\n");

    // Table header
    output.push_str(&format!(
        "| {} | {} | {} |\n",
        messages.col_item, messages.col_count, messages.col_status
    ));
    output.push_str(&super::super::table::make_separator(&[
        messages.col_item,
        messages.col_count,
        messages.col_status,
    ]));

    // Package count rows
    let direct_count = components.iter().filter(|c| c.is_direct_dependency).count();
    let transitive_count = components
        .iter()
        .filter(|c| !c.is_direct_dependency)
        .count();
    output.push_str(&format!(
        "| {} | {} | ✅ |\n",
        messages.label_direct_deps, direct_count
    ));
    output.push_str(&format!(
        "| {} | {} | ✅ |\n",
        messages.label_transitive_deps, transitive_count
    ));

    // Group filter row (only when group filtering was applied)
    if !group_filter.is_empty() {
        output.push_str(&format!(
            "| {} | {} | ✅ |\n",
            messages.label_group_filter,
            group_filter.join(", "),
        ));
    }

    // Vulnerability rows
    let mut has_critical = false;
    let mut has_warning = false;
    if let Some(vuln_report) = vulnerabilities {
        let counts = vuln_report.counts_by_severity();
        // Malicious row is emitted only when present, so reports without
        // malicious advisories keep their existing summary unchanged.
        if counts.malicious > 0 {
            has_critical = true;
            output.push_str(&format!(
                "| {} | {} | ❌ |\n",
                messages.label_vuln_malicious, counts.malicious
            ));
        }
        let critical_status = if counts.critical > 0 {
            has_critical = true;
            "❌"
        } else {
            "✅"
        };
        let high_status = if counts.high > 0 {
            has_warning = true;
            "⚠️"
        } else {
            "✅"
        };
        let medium_status = if counts.medium > 0 {
            has_warning = true;
            "⚠️"
        } else {
            "✅"
        };
        let low_status = if counts.low > 0 {
            has_warning = true;
            "⚠️"
        } else {
            "✅"
        };
        output.push_str(&format!(
            "| {} | {} | {} |\n",
            messages.label_vuln_critical, counts.critical, critical_status
        ));
        output.push_str(&format!(
            "| {} | {} | {} |\n",
            messages.label_vuln_high, counts.high, high_status
        ));
        output.push_str(&format!(
            "| {} | {} | {} |\n",
            messages.label_vuln_medium, counts.medium, medium_status
        ));
        output.push_str(&format!(
            "| {} | {} | {} |\n",
            messages.label_vuln_low, counts.low, low_status
        ));
        // Emitted only when present, like the malicious row.
        if counts.unknown > 0 {
            has_warning = true;
            output.push_str(&format!(
                "| {} | {} | ⚠️ |\n",
                messages.label_vuln_unknown, counts.unknown
            ));
        }
    } else {
        skip_notes.push(messages.label_vuln_check_skipped);
    }

    // License violations row
    let violation_count = license_compliance
        .map(|lc| lc.summary.violation_count)
        .unwrap_or(0);
    let license_status = if violation_count > 0 {
        has_critical = true;
        "❌"
    } else {
        "✅"
    };
    output.push_str(&format!(
        "| {} | {} | {} |\n",
        messages.label_license_violations, violation_count, license_status
    ));

    // Abandoned packages row
    match abandoned_packages {
        Some(report) => {
            let n = report.total_count();
            let abandoned_status = if n > 0 {
                has_warning = true;
                "⚠️"
            } else {
                "✅"
            };
            output.push_str(&format!(
                "| {} | {} | {} |\n",
                messages.label_abandoned_packages, n, abandoned_status
            ));
        }
        None => skip_notes.push(messages.label_abandoned_check_skipped),
    }

    // Yanked packages row
    match yanked_packages {
        Some(report) => {
            let n = report.total_count();
            let yanked_status = if n > 0 {
                has_warning = true;
                "⚠️"
            } else {
                "✅"
            };
            output.push_str(&format!(
                "| {} | {} | {} |\n",
                messages.label_yanked_packages, n, yanked_status
            ));
        }
        None => skip_notes.push(messages.label_yanked_check_skipped),
    }

    // Fresh releases row: emitted only when present, like the malicious row, so
    // runs without findings (or without the check) keep their output unchanged.
    if let Some(report) = fresh_releases.filter(|r| !r.is_empty()) {
        has_warning = true;
        output.push_str(&format!(
            "| {} | {} | ⚠️ |\n",
            messages.label_fresh_releases,
            report.total_count()
        ));
    }

    // Each note is its own paragraph, separated by a blank line.
    for note in skip_notes {
        output.push('\n');
        output.push_str(note);
        output.push('\n');
    }

    // Overall line
    output.push('\n');
    let overall = if has_critical {
        messages.overall_action_required
    } else if has_warning {
        messages.overall_attention_recommended
    } else {
        messages.overall_no_issues
    };
    output.push_str(overall);
    output.push_str("\n\n");
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::application::read_models::{
        AbandonedPackageView, AbandonedPackagesReport, ComponentView, FreshReleaseReport,
        FreshReleaseView, GenerationContext, LicenseComplianceSummary, LicenseComplianceView,
        SbomMetadataView, SeverityView, VulnerabilityReportView, VulnerabilityView,
        YankedPackagesReport,
    };
    use crate::i18n::{Locale, Messages};
    use chrono::NaiveDate;

    fn base_model() -> SbomReadModel {
        SbomReadModel {
            metadata: SbomMetadataView {
                timestamp: String::new(),
                tool_name: String::new(),
                tool_version: String::new(),
                serial_number: String::new(),
                component: None,
                generation_context: GenerationContext::default(),
            },
            components: vec![],
            dependencies: None,
            vulnerabilities: None,
            license_compliance: None,
            resolution_guide: None,
            upgrade_recommendations: None,
            abandoned_packages: None,
            non_pypi_packages: None,
            python_compatibility: None,
            yanked_packages: None,
            fresh_releases: None,
            explain_view: None,
            dependency_tree: None,
            baseline_suppressed_count: 0,
            applied_group_filter: vec![],
            minimum_elements: None,
        }
    }

    fn make_component(is_direct: bool) -> ComponentView {
        ComponentView {
            bom_ref: String::new(),
            name: String::new(),
            version: String::new(),
            purl: String::new(),
            license: None,
            description: None,
            sha256_hash: None,
            is_direct_dependency: is_direct,
        }
    }

    fn make_vuln(severity: SeverityView) -> VulnerabilityView {
        VulnerabilityView {
            bom_ref: String::new(),
            id: String::new(),
            affected_component: String::new(),
            affected_component_name: String::new(),
            affected_version: String::new(),
            cvss_score: None,
            cvss_vector: None,
            severity,
            fixed_version: None,
            description: None,
            source_url: None,
            epss_percentile: None,
            in_kev: None,
            is_malicious: false,
        }
    }

    fn make_license_compliance(violation_count: usize) -> LicenseComplianceView {
        LicenseComplianceView {
            violations: vec![],
            warnings: vec![],
            has_violations: violation_count > 0,
            summary: LicenseComplianceSummary {
                violation_count,
                warning_count: 0,
            },
        }
    }

    fn render_summary(
        locale: Locale,
        components: &[ComponentView],
        vulnerabilities: Option<VulnerabilityReportView>,
        license_compliance: Option<LicenseComplianceView>,
    ) -> String {
        render_summary_with_abandoned(
            locale,
            components,
            vulnerabilities,
            license_compliance,
            None,
        )
    }

    fn render_summary_with_abandoned(
        locale: Locale,
        components: &[ComponentView],
        vulnerabilities: Option<VulnerabilityReportView>,
        license_compliance: Option<LicenseComplianceView>,
        abandoned_packages: Option<AbandonedPackagesReport>,
    ) -> String {
        let mut model = base_model();
        model.components = components.to_vec();
        model.vulnerabilities = vulnerabilities;
        model.license_compliance = license_compliance;
        model.abandoned_packages = abandoned_packages;
        let messages = Messages::for_locale(locale);
        let mut output = String::new();
        render(messages, &mut output, &model);
        output
    }

    fn render_summary_with_groups(
        locale: Locale,
        components: &[ComponentView],
        vulnerabilities: Option<VulnerabilityReportView>,
        group_filter: &[String],
    ) -> String {
        let mut model = base_model();
        model.components = components.to_vec();
        model.vulnerabilities = vulnerabilities;
        model.applied_group_filter = group_filter.to_vec();
        let messages = Messages::for_locale(locale);
        let mut output = String::new();
        render(messages, &mut output, &model);
        output
    }

    #[test]
    fn test_summary_section_header_en() {
        let output = render_summary(Locale::En, &[], None, None);
        assert!(output.starts_with("## Summary\n\n"));
    }

    #[test]
    fn test_summary_section_header_ja() {
        let output = render_summary(Locale::Ja, &[], None, None);
        assert!(output.starts_with("## サマリー\n\n"));
    }

    #[test]
    fn test_summary_package_counts_en() {
        let components = vec![
            make_component(true),
            make_component(true),
            make_component(false),
        ];
        let output = render_summary(Locale::En, &components, None, None);
        assert!(output.contains("| Direct dependencies | 2 | ✅ |"));
        assert!(output.contains("| Transitive dependencies | 1 | ✅ |"));
    }

    #[test]
    fn test_summary_package_counts_ja() {
        let components = vec![
            make_component(true),
            make_component(false),
            make_component(false),
        ];
        let output = render_summary(Locale::Ja, &components, None, None);
        assert!(output.contains("| 直接依存パッケージ | 1 | ✅ |"));
        assert!(output.contains("| 間接依存パッケージ | 2 | ✅ |"));
    }

    #[test]
    fn test_vuln_check_skipped_en() {
        let output = render_summary(Locale::En, &[], None, None);
        assert!(output.contains("_Vulnerability check skipped._"));
        assert!(!output.contains("Vulnerabilities (CRITICAL)"));
    }

    #[test]
    fn test_vuln_check_skipped_ja() {
        let output = render_summary(Locale::Ja, &[], None, None);
        assert!(output.contains("_脆弱性チェックはスキップされました。_"));
        assert!(!output.contains("脆弱性 (CRITICAL)"));
    }

    #[test]
    fn test_vuln_rows_present_when_check_enabled() {
        let report = VulnerabilityReportView::default();
        let output = render_summary(Locale::En, &[], Some(report), None);
        assert!(output.contains("| Vulnerabilities (CRITICAL) | 0 | ✅ |"));
        assert!(output.contains("| Vulnerabilities (HIGH) | 0 | ✅ |"));
        assert!(output.contains("| Vulnerabilities (MEDIUM) | 0 | ✅ |"));
        assert!(output.contains("| Vulnerabilities (LOW) | 0 | ✅ |"));
        assert!(!output.contains("_Vulnerability check skipped._"));
    }

    #[test]
    fn test_vuln_critical_status_is_error() {
        let report = VulnerabilityReportView {
            actionable: vec![make_vuln(SeverityView::Critical)],
            ..Default::default()
        };
        let output = render_summary(Locale::En, &[], Some(report), None);
        assert!(output.contains("| Vulnerabilities (CRITICAL) | 1 | ❌ |"));
        assert!(output.contains("**Overall: Action required**"));
    }

    fn make_malicious_vuln() -> VulnerabilityView {
        VulnerabilityView {
            is_malicious: true,
            ..make_vuln(SeverityView::None)
        }
    }

    #[test]
    fn test_malicious_row_en() {
        let report = VulnerabilityReportView {
            actionable: vec![make_malicious_vuln()],
            ..Default::default()
        };
        let output = render_summary(Locale::En, &[], Some(report), None);
        assert!(output.contains("| Malicious packages | 1 | ❌ |"));
        assert!(output.contains("**Overall: Action required**"));
    }

    #[test]
    fn test_malicious_row_ja() {
        let report = VulnerabilityReportView {
            informational: vec![make_malicious_vuln()],
            ..Default::default()
        };
        let output = render_summary(Locale::Ja, &[], Some(report), None);
        assert!(output.contains("| 悪意のあるパッケージ | 1 | ❌ |"));
        assert!(output.contains(Messages::for_locale(Locale::Ja).overall_action_required));
    }

    #[test]
    fn test_malicious_row_precedes_critical_row() {
        let report = VulnerabilityReportView {
            actionable: vec![make_malicious_vuln()],
            ..Default::default()
        };
        let output = render_summary(Locale::En, &[], Some(report), None);
        let malicious = output.find("| Malicious packages |").unwrap();
        let critical = output.find("| Vulnerabilities (CRITICAL) |").unwrap();
        assert!(malicious < critical);
    }

    #[test]
    fn test_malicious_row_absent_when_zero() {
        let report = VulnerabilityReportView {
            actionable: vec![make_vuln(SeverityView::Critical)],
            ..Default::default()
        };
        let output = render_summary(Locale::En, &[], Some(report), None);
        assert!(!output.contains("Malicious"));
    }

    #[test]
    fn test_malicious_not_counted_in_severity_rows() {
        let report = VulnerabilityReportView {
            actionable: vec![make_malicious_vuln(), make_vuln(SeverityView::Critical)],
            ..Default::default()
        };
        let output = render_summary(Locale::En, &[], Some(report), None);
        assert!(output.contains("| Malicious packages | 1 | ❌ |"));
        assert!(output.contains("| Vulnerabilities (CRITICAL) | 1 | ❌ |"));
    }

    #[test]
    fn test_vuln_high_status_is_warning() {
        let report = VulnerabilityReportView {
            actionable: vec![make_vuln(SeverityView::High)],
            ..Default::default()
        };
        let output = render_summary(Locale::En, &[], Some(report), None);
        assert!(output.contains("| Vulnerabilities (HIGH) | 1 | ⚠️ |"));
        assert!(output.contains("**Overall: Attention recommended**"));
    }

    #[test]
    fn test_vuln_medium_status_is_warning() {
        let report = VulnerabilityReportView {
            actionable: vec![make_vuln(SeverityView::Medium)],
            ..Default::default()
        };
        let output = render_summary(Locale::En, &[], Some(report), None);
        assert!(output.contains("| Vulnerabilities (MEDIUM) | 1 | ⚠️ |"));
        assert!(output.contains("**Overall: Attention recommended**"));
    }

    #[test]
    fn test_vuln_low_status_is_warning() {
        let report = VulnerabilityReportView {
            informational: vec![make_vuln(SeverityView::Low)],
            ..Default::default()
        };
        let output = render_summary(Locale::En, &[], Some(report), None);
        assert!(output.contains("| Vulnerabilities (LOW) | 1 | ⚠️ |"));
        assert!(output.contains("**Overall: Attention recommended**"));
    }

    #[test]
    fn test_license_violation_status_is_error() {
        let license = make_license_compliance(2);
        let output = render_summary(Locale::En, &[], None, Some(license));
        assert!(output.contains("| License violations | 2 | ❌ |"));
        assert!(output.contains("**Overall: Action required**"));
    }

    #[test]
    fn test_license_no_violation_status_is_ok() {
        let license = make_license_compliance(0);
        let output = render_summary(Locale::En, &[], None, Some(license));
        assert!(output.contains("| License violations | 0 | ✅ |"));
    }

    #[test]
    fn test_overall_no_issues_en() {
        let report = VulnerabilityReportView::default();
        let license = make_license_compliance(0);
        let output = render_summary(Locale::En, &[], Some(report), Some(license));
        assert!(output.contains("**Overall: No issues found** ✅"));
    }

    #[test]
    fn test_overall_no_issues_when_all_checks_skipped() {
        let output = render_summary(Locale::En, &[], None, None);
        assert!(output.contains("**Overall: No issues found** ✅"));
    }

    #[test]
    fn test_overall_no_issues_ja() {
        let report = VulnerabilityReportView::default();
        let license = make_license_compliance(0);
        let output = render_summary(Locale::Ja, &[], Some(report), Some(license));
        assert!(output.contains("**総合判定: 問題なし** ✅"));
    }

    #[test]
    fn test_overall_action_required_ja() {
        let report = VulnerabilityReportView {
            actionable: vec![make_vuln(SeverityView::Critical)],
            ..Default::default()
        };
        let output = render_summary(Locale::Ja, &[], Some(report), None);
        assert!(output.contains("**総合判定: 対応が必要です**"));
    }

    #[test]
    fn test_overall_attention_recommended_ja() {
        let report = VulnerabilityReportView {
            actionable: vec![make_vuln(SeverityView::High)],
            ..Default::default()
        };
        let output = render_summary(Locale::Ja, &[], Some(report), None);
        assert!(output.contains("**総合判定: 注意が必要です**"));
    }

    #[test]
    fn test_license_compliance_none_shows_zero_violations() {
        let output = render_summary(Locale::En, &[], None, None);
        assert!(output.contains("| License violations | 0 | ✅ |"));
    }

    #[test]
    fn test_critical_overrides_warning_in_overall() {
        let report = VulnerabilityReportView {
            actionable: vec![
                make_vuln(SeverityView::Critical),
                make_vuln(SeverityView::High),
            ],
            ..Default::default()
        };
        let output = render_summary(Locale::En, &[], Some(report), None);
        assert!(output.contains("**Overall: Action required**"));
        assert!(!output.contains("**Overall: Attention recommended**"));
    }

    fn make_abandoned_report(count: usize) -> AbandonedPackagesReport {
        let packages = (0..count)
            .map(|i| AbandonedPackageView {
                name: format!("pkg-{i}"),
                version: "1.0.0".to_string(),
                last_release_date: NaiveDate::from_ymd_opt(2020, 1, 1).unwrap(),
                days_inactive: 800,
                is_direct: true,
            })
            .collect();
        AbandonedPackagesReport {
            packages,
            threshold_days: 730,
        }
    }

    #[test]
    fn test_abandoned_check_skipped_en() {
        let output = render_summary(Locale::En, &[], None, None);
        assert!(output.contains("_Abandoned package check skipped._"));
        assert!(!output.contains("Abandoned packages"));
    }

    #[test]
    fn test_abandoned_check_skipped_ja() {
        let output = render_summary(Locale::Ja, &[], None, None);
        assert!(output.contains("_放置パッケージチェックはスキップされました。_"));
    }

    #[test]
    fn test_abandoned_zero_shows_ok_en() {
        let report = make_abandoned_report(0);
        let output = render_summary_with_abandoned(Locale::En, &[], None, None, Some(report));
        assert!(output.contains("| Abandoned packages | 0 | ✅ |"));
        assert!(!output.contains("_Abandoned package check skipped._"));
    }

    #[test]
    fn test_abandoned_nonzero_shows_warning_en() {
        let report = make_abandoned_report(3);
        let output = render_summary_with_abandoned(Locale::En, &[], None, None, Some(report));
        assert!(output.contains("| Abandoned packages | 3 | ⚠️ |"));
        assert!(output.contains("**Overall: Attention recommended**"));
    }

    #[test]
    fn test_abandoned_nonzero_shows_warning_ja() {
        let report = make_abandoned_report(2);
        let output = render_summary_with_abandoned(Locale::Ja, &[], None, None, Some(report));
        assert!(output.contains("| 放置パッケージ | 2 | ⚠️ |"));
        assert!(output.contains("**総合判定: 注意が必要です**"));
    }

    #[test]
    fn test_abandoned_warning_does_not_override_critical() {
        let vuln_report = VulnerabilityReportView {
            actionable: vec![make_vuln(SeverityView::Critical)],
            ..Default::default()
        };
        let abandoned = make_abandoned_report(1);
        let output = render_summary_with_abandoned(
            Locale::En,
            &[],
            Some(vuln_report),
            None,
            Some(abandoned),
        );
        assert!(output.contains("**Overall: Action required**"));
        assert!(!output.contains("**Overall: Attention recommended**"));
    }

    #[test]
    fn test_group_filter_row_present_en() {
        let groups = vec!["dev".to_string(), "lint".to_string()];
        let output = render_summary_with_groups(Locale::En, &[], None, &groups);
        assert!(output.contains("| Dependency group filter | dev, lint | ✅ |"));
    }

    #[test]
    fn test_group_filter_row_present_ja() {
        let groups = vec!["dev".to_string(), "lint".to_string()];
        let output = render_summary_with_groups(Locale::Ja, &[], None, &groups);
        assert!(output.contains("| 依存グループフィルター | dev, lint | ✅ |"));
    }

    #[test]
    fn test_group_filter_row_absent_when_empty() {
        let output = render_summary_with_groups(Locale::En, &[], None, &[]);
        assert!(!output.contains("Dependency group filter"));
        assert!(!output.contains("依存グループフィルター"));
    }

    #[test]
    fn test_group_filter_row_after_transitive_before_vuln() {
        let groups = vec!["dev".to_string()];
        let report = VulnerabilityReportView::default();
        let output = render_summary_with_groups(Locale::En, &[], Some(report), &groups);
        let transitive_pos = output.find("Transitive dependencies").unwrap();
        let group_filter_pos = output.find("Dependency group filter").unwrap();
        let vuln_pos = output.find("Vulnerabilities (CRITICAL)").unwrap();
        assert!(transitive_pos < group_filter_pos);
        assert!(group_filter_pos < vuln_pos);
    }

    #[test]
    fn test_unknown_row_only_when_present() {
        let report = VulnerabilityReportView {
            actionable: vec![make_vuln(SeverityView::Unknown)],
            ..Default::default()
        };
        let output = render_summary(Locale::En, &[], Some(report.clone()), None);
        assert!(output.contains("| Vulnerabilities (UNKNOWN) | 1 | ⚠️ |"));
        assert!(output.contains(Messages::for_locale(Locale::En).overall_attention_recommended));

        let output = render_summary(Locale::Ja, &[], Some(report), None);
        assert!(output.contains("| 脆弱性 (UNKNOWN) | 1 | ⚠️ |"));

        let output = render_summary(
            Locale::En,
            &[],
            Some(VulnerabilityReportView::default()),
            None,
        );
        assert!(!output.contains("UNKNOWN"));
    }

    // ===== Fresh releases row tests =====

    fn make_fresh_report(count: usize) -> FreshReleaseReport {
        use chrono::{TimeZone, Utc};
        FreshReleaseReport {
            findings: (0..count)
                .map(|i| FreshReleaseView {
                    name: format!("pkg-{}", i),
                    version: "1.0.0".to_string(),
                    is_direct: false,
                    upload_time: Utc.with_ymd_and_hms(2026, 12, 18, 0, 0, 0).unwrap(),
                    days_since_release: 2,
                })
                .collect(),
            threshold_days: 7,
        }
    }

    fn render_summary_with_fresh(
        locale: Locale,
        vulnerabilities: Option<VulnerabilityReportView>,
        fresh_releases: Option<FreshReleaseReport>,
    ) -> String {
        let mut model = base_model();
        model.vulnerabilities = vulnerabilities;
        model.fresh_releases = fresh_releases;
        let mut output = String::new();
        render(Messages::for_locale(locale), &mut output, &model);
        output
    }

    #[test]
    fn test_fresh_releases_row_present_en() {
        let output = render_summary_with_fresh(Locale::En, None, Some(make_fresh_report(2)));
        assert!(output.contains("| Fresh releases | 2 | ⚠️ |"));
        assert!(output.contains("**Overall: Attention recommended**"));
    }

    #[test]
    fn test_fresh_releases_row_present_ja() {
        let output = render_summary_with_fresh(Locale::Ja, None, Some(make_fresh_report(1)));
        assert!(output.contains("| 新規リリース | 1 | ⚠️ |"));
        assert!(output.contains(Messages::for_locale(Locale::Ja).overall_attention_recommended));
    }

    #[test]
    fn test_fresh_releases_row_absent_when_none() {
        let output = render_summary_with_fresh(Locale::En, None, None);
        assert!(!output.contains("Fresh releases"));
        assert!(!output.contains("Fresh release"));
        assert!(output.contains("**Overall: No issues found** ✅"));
    }

    #[test]
    fn test_fresh_releases_row_absent_when_empty() {
        let output = render_summary_with_fresh(Locale::En, None, Some(make_fresh_report(0)));
        assert!(!output.contains("Fresh releases"));
        assert!(output.contains("**Overall: No issues found** ✅"));
    }

    #[test]
    fn test_fresh_releases_warning_does_not_override_critical() {
        let report = VulnerabilityReportView {
            actionable: vec![make_vuln(SeverityView::Critical)],
            ..Default::default()
        };
        let output =
            render_summary_with_fresh(Locale::En, Some(report), Some(make_fresh_report(1)));
        assert!(output.contains("| Fresh releases | 1 | ⚠️ |"));
        assert!(output.contains("**Overall: Action required**"));
    }

    // ===== Skip-note placement tests =====

    /// Renders the English summary with each check enabled (no findings) or disabled.
    fn render_summary_with_checks(
        vuln: bool,
        abandoned: bool,
        yanked: bool,
        fresh: bool,
    ) -> String {
        let mut model = base_model();
        model.vulnerabilities = vuln.then(VulnerabilityReportView::default);
        model.abandoned_packages = abandoned.then(|| make_abandoned_report(0));
        model.yanked_packages = yanked.then(|| YankedPackagesReport { packages: vec![] });
        model.fresh_releases = fresh.then(|| make_fresh_report(1));
        let mut output = String::new();
        render(Messages::for_locale(Locale::En), &mut output, &model);
        output
    }

    #[test]
    fn test_render_every_check_combination_keeps_single_table() {
        for bits in 0..16u8 {
            let [vuln, abandoned, yanked, fresh] = [1, 2, 4, 8].map(|mask| bits & mask != 0);
            let output = render_summary_with_checks(vuln, abandoned, yanked, fresh);
            let context = format!(
                "vuln={vuln} abandoned={abandoned} yanked={yanked} fresh={fresh}\n{output}"
            );

            let lines: Vec<&str> = output.lines().collect();
            let first_row = lines.iter().position(|l| l.starts_with('|')).unwrap();
            let last_row = lines.iter().rposition(|l| l.starts_with('|')).unwrap();
            assert!(
                lines[first_row..=last_row]
                    .iter()
                    .all(|l| l.starts_with('|')),
                "table is not contiguous: {context}"
            );

            let overall = lines
                .iter()
                .position(|l| l.starts_with("**Overall"))
                .unwrap();
            for (enabled, row, note) in [
                (
                    vuln,
                    "| Vulnerabilities (CRITICAL) | 0 | ✅ |",
                    "_Vulnerability check skipped._",
                ),
                (
                    abandoned,
                    "| Abandoned packages | 0 | ✅ |",
                    "_Abandoned package check skipped._",
                ),
                (
                    yanked,
                    "| Yanked packages | 0 | ✅ |",
                    "_Yanked package check skipped._",
                ),
            ] {
                assert_eq!(lines.contains(&row), enabled, "{row}: {context}");
                let note_line = lines.iter().position(|l| *l == note);
                assert_eq!(note_line.is_none(), enabled, "{note}: {context}");
                if let Some(i) = note_line {
                    assert!(last_row < i && i < overall, "{note}: {context}");
                }
            }
            assert_eq!(
                lines.contains(&"| Fresh releases | 1 | ⚠️ |"),
                fresh,
                "{context}"
            );
        }
    }

    #[test]
    fn test_render_all_checks_skipped_separates_notes_with_blank_lines() {
        let output = render_summary_with_checks(false, false, false, false);
        assert!(output.ends_with(
            "| License violations | 0 | ✅ |\n\n\
             _Vulnerability check skipped._\n\n\
             _Abandoned package check skipped._\n\n\
             _Yanked package check skipped._\n\n\
             **Overall: No issues found** ✅\n\n"
        ));
    }

    #[test]
    fn test_render_no_check_skipped_puts_overall_after_table() {
        let output = render_summary_with_checks(true, true, true, false);
        assert!(
            output.ends_with("| Yanked packages | 0 | ✅ |\n\n**Overall: No issues found** ✅\n\n")
        );
    }
}
