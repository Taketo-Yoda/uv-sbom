//! Vulnerability Report section.
//!
//! Split by responsibility (#1271): `findings` renders the summary line and the
//! actionable/informational tables, `malicious` renders the block for OSV
//! malicious-package advisories, and `epss` formats EPSS percentiles (also used
//! by the Resolution Guide section).

mod epss;
mod findings;
mod malicious;

pub(super) use epss::format_epss_percentile;

use crate::application::read_models::{VulnerabilityReportView, VulnerabilityView};
use crate::i18n::Messages;
use findings::{
    render_actionable_vulnerabilities, render_informational_vulnerabilities,
    render_vulnerability_summary,
};
use malicious::render_malicious_vulnerabilities;
use std::collections::HashSet;

fn has_exploitability_data(
    actionable: &[VulnerabilityView],
    informational: &[VulnerabilityView],
) -> bool {
    actionable
        .iter()
        .chain(informational.iter())
        .any(|v| v.epss_percentile.is_some())
}

/// Renders the vulnerabilities section
pub(super) fn render_vulnerabilities(
    messages: &'static Messages,
    verified_packages: Option<&HashSet<String>>,
    output: &mut String,
    vulns: &VulnerabilityReportView,
    baseline_suppressed_count: usize,
) {
    output.push('\n');
    output.push_str(messages.section_vuln_report);
    output.push_str("\n\n");

    // Malicious-package advisories get their own block and are kept out of the
    // regular tables. #1042 always places them in `actionable`; `informational`
    // is split too so a differently built read model cannot show one twice.
    let (malicious_actionable, actionable): (Vec<_>, Vec<_>) = vulns
        .actionable
        .iter()
        .cloned()
        .partition(|v| v.is_malicious);
    let (malicious_informational, informational): (Vec<_>, Vec<_>) = vulns
        .informational
        .iter()
        .cloned()
        .partition(|v| v.is_malicious);
    let malicious: Vec<&VulnerabilityView> = malicious_actionable
        .iter()
        .chain(malicious_informational.iter())
        .collect();

    // The malicious block has no EPSS/KEV columns, so only the regular tables
    // decide whether those columns and their attribution are shown.
    let show_exploitability = has_exploitability_data(&actionable, &informational);

    // Summary section
    render_vulnerability_summary(messages, output, &vulns.summary);

    if !malicious.is_empty() {
        render_malicious_vulnerabilities(messages, verified_packages, output, &malicious);
    }

    // Actionable vulnerabilities (warning section)
    if actionable.is_empty() {
        if malicious.is_empty() {
            output.push_str(messages.warn_no_vuln_above_threshold);
            output.push_str("\n\n");
        }
    } else {
        render_actionable_vulnerabilities(
            messages,
            verified_packages,
            output,
            &actionable,
            show_exploitability,
        );
    }

    // Informational vulnerabilities
    if !informational.is_empty() {
        render_informational_vulnerabilities(
            messages,
            verified_packages,
            output,
            &informational,
            show_exploitability,
        );
    }

    // Baseline suppression footnote
    if baseline_suppressed_count > 0 {
        output.push('\n');
        output.push_str(&Messages::format(
            messages.footnote_baseline_suppressed,
            &[&baseline_suppressed_count.to_string()],
        ));
        output.push('\n');
    }

    // Attribution
    output.push_str("\n---\n\n");
    output.push_str(messages.label_osv_attribution);
    output.push('\n');
    if show_exploitability {
        output.push_str(messages.label_epss_kev_attribution);
        output.push('\n');
    }
}

/// Shared fixtures for the tests of this module and its sub-modules.
#[cfg(test)]
mod test_support {
    use crate::application::read_models::{
        SeverityView, VulnerabilityReportView, VulnerabilitySummary, VulnerabilityView,
    };
    use crate::i18n::{Locale, Messages};

    pub(super) fn messages() -> &'static Messages {
        Messages::for_locale(Locale::En)
    }

    pub(super) fn make_vuln(
        id: &str,
        name: &str,
        version: &str,
        severity: SeverityView,
        is_malicious: bool,
        epss_percentile: Option<f32>,
    ) -> VulnerabilityView {
        VulnerabilityView {
            bom_ref: format!("vuln-{id}"),
            id: id.to_string(),
            affected_component: format!("pkg:pypi/{name}@{version}"),
            affected_component_name: name.to_string(),
            affected_version: version.to_string(),
            cvss_score: if is_malicious { None } else { Some(9.8) },
            cvss_vector: None,
            severity,
            fixed_version: None,
            description: None,
            source_url: None,
            epss_percentile,
            in_kev: epss_percentile.map(|_| false),
            is_malicious,
        }
    }

    pub(super) fn report(
        actionable: Vec<VulnerabilityView>,
        informational: Vec<VulnerabilityView>,
    ) -> VulnerabilityReportView {
        VulnerabilityReportView {
            summary: VulnerabilitySummary {
                total_count: actionable.len() + informational.len(),
                affected_package_count: 1,
            },
            actionable,
            informational,
        }
    }

    pub(super) fn render(messages: &'static Messages, vulns: &VulnerabilityReportView) -> String {
        render_with_baseline(messages, vulns, 0)
    }

    pub(super) fn render_with_baseline(
        messages: &'static Messages,
        vulns: &VulnerabilityReportView,
        baseline_suppressed_count: usize,
    ) -> String {
        let mut output = String::new();
        super::render_vulnerabilities(
            messages,
            None,
            &mut output,
            vulns,
            baseline_suppressed_count,
        );
        output
    }
}

#[cfg(test)]
mod tests {
    use super::test_support::{make_vuln, messages, render, render_with_baseline, report};
    use crate::application::read_models::SeverityView;
    use crate::i18n::{Locale, Messages};

    #[test]
    fn test_render_vulnerabilities_without_malicious_is_unchanged() {
        let vulns = report(
            vec![make_vuln(
                "CVE-2024-1111",
                "requests",
                "2.31.0",
                SeverityView::Critical,
                false,
                None,
            )],
            vec![make_vuln(
                "CVE-2024-3333",
                "requests",
                "2.31.0",
                SeverityView::Low,
                false,
                None,
            )],
        );

        let expected = "\n## Vulnerability Report\n\n\
**Found 2 vulnerabilities in 1 package.**\n\n\
### ⚠️Warning Found 1 vulnerability in 1 package.\n\n\
| Package | Current Version | Fixed Version | CVSS | Severity | Vulnerability ID |\n\
|---------|-----------------|---------------|------|----------|------------------|\n\
| [requests](https://pypi.org/project/requests/) | 2.31.0 | N/A | 9.8 | 🔴 CRITICAL | [CVE-2024-1111](https://nvd.nist.gov/vuln/detail/CVE-2024-1111) |\n\
\n\
### ℹ️Info Found 1 vulnerability in 1 package.\n\n\
| Package | Current Version | Fixed Version | CVSS | Severity | Vulnerability ID |\n\
|---------|-----------------|---------------|------|----------|------------------|\n\
| [requests](https://pypi.org/project/requests/) | 2.31.0 | N/A | 9.8 | 🟢 LOW | [CVE-2024-3333](https://nvd.nist.gov/vuln/detail/CVE-2024-3333) |\n\
\n---\n\n";
        let output = render(messages(), &vulns);
        assert!(output.starts_with(expected), "unexpected output:\n{output}");
        assert_eq!(
            output,
            format!("{expected}{}\n", messages().label_osv_attribution)
        );
    }

    #[test]
    fn test_render_vulnerabilities_without_malicious_empty_actionable_is_unchanged() {
        let vulns = report(vec![], vec![]);
        let output = render(messages(), &vulns);
        assert_eq!(
            output,
            format!(
                "\n## Vulnerability Report\n\n\
**Found 0 vulnerabilities in 1 package.**\n\n\
### ⚠️Warning No vulnerabilities found above threshold.\n\n\
\n---\n\n{}\n",
                messages().label_osv_attribution
            )
        );
    }

    #[test]
    fn test_render_malicious_block_before_actionable_and_not_duplicated() {
        let vulns = report(
            vec![
                make_vuln(
                    "CVE-2024-1111",
                    "requests",
                    "2.31.0",
                    SeverityView::Critical,
                    false,
                    None,
                ),
                make_vuln(
                    "MAL-2024-1234",
                    "evil-pkg",
                    "1.0.0",
                    SeverityView::None,
                    true,
                    None,
                ),
            ],
            vec![make_vuln(
                "MAL-2024-5678",
                "evil-pkg",
                "1.0.0",
                SeverityView::None,
                true,
                None,
            )],
        );

        let output = render(messages(), &vulns);

        let block = output.find("### 🚨Alert").expect("malicious block");
        let actionable = output
            .find("### ⚠️Warning Found")
            .expect("actionable table");
        assert!(block < actionable);
        // Only the non-malicious entry is counted in the actionable table.
        assert!(output.contains("### ⚠️Warning Found 1 vulnerability in 1 package."));
        assert_eq!(output.matches("MAL-2024-1234](").count(), 1);
        assert_eq!(output.matches("MAL-2024-5678](").count(), 1);
        assert!(!output.contains("### ℹ️Info"));
    }

    #[test]
    fn test_render_only_malicious_omits_no_vuln_above_threshold() {
        let vulns = report(
            vec![make_vuln(
                "MAL-2024-1234",
                "evil-pkg",
                "1.0.0",
                SeverityView::None,
                true,
                None,
            )],
            vec![],
        );

        let output = render(messages(), &vulns);

        assert!(output.contains("### 🚨Alert"));
        assert!(!output.contains(messages().warn_no_vuln_above_threshold));
        assert!(!output.contains("### ⚠️Warning"));
    }

    #[test]
    fn test_render_malicious_epss_does_not_enable_exploitability_columns() {
        let vulns = report(
            vec![
                make_vuln(
                    "CVE-2024-1111",
                    "requests",
                    "2.31.0",
                    SeverityView::Critical,
                    false,
                    None,
                ),
                make_vuln(
                    "MAL-2024-1234",
                    "evil-pkg",
                    "1.0.0",
                    SeverityView::None,
                    true,
                    Some(0.5),
                ),
            ],
            vec![],
        );

        let output = render(messages(), &vulns);

        assert!(!output.contains(messages().col_epss));
        assert!(!output.contains(messages().label_epss_kev_attribution));
    }

    #[test]
    fn test_render_regular_epss_still_enables_exploitability_columns() {
        let vulns = report(
            vec![make_vuln(
                "CVE-2024-1111",
                "requests",
                "2.31.0",
                SeverityView::Critical,
                false,
                Some(0.97),
            )],
            vec![],
        );

        let output = render(messages(), &vulns);

        assert!(output.contains("97th percentile"));
        assert!(output.contains(messages().label_epss_kev_attribution));
    }

    #[test]
    fn test_render_vulnerabilities_empty_report_ja() {
        let output = render(Messages::for_locale(Locale::Ja), &report(vec![], vec![]));
        assert!(output.contains("## 脆弱性レポート"));
        assert!(output.contains("### ⚠️警告 しきい値を超える脆弱性は見つかりませんでした。"));
        assert!(output.contains(
            "*脆弱性データは [OSV](https://osv.dev) より CC-BY 4.0 ライセンスの下で提供されています*"
        ));
        assert!(!output.contains("## Vulnerability Report"));
        assert!(!output.contains("No vulnerabilities found above threshold."));
        assert!(!output.contains("*Vulnerability data provided by"));
    }

    #[test]
    fn test_render_vulnerabilities_actionable_ja() {
        let vulns = report(
            vec![
                make_vuln(
                    "CVE-2024-1234",
                    "requests",
                    "2.31.0",
                    SeverityView::Critical,
                    false,
                    None,
                ),
                make_vuln(
                    "CVE-2024-5678",
                    "requests",
                    "2.31.0",
                    SeverityView::High,
                    false,
                    None,
                ),
            ],
            vec![],
        );
        let output = render(Messages::for_locale(Locale::Ja), &vulns);
        assert!(output.contains("## 脆弱性レポート"));
        assert!(output.contains("**2件の脆弱性が1個のパッケージで見つかりました。**"));
        assert!(output.contains("### ⚠️警告 2件の脆弱性が1個のパッケージで見つかりました。"));
        // CVE IDs stay in their original form regardless of locale
        assert!(output.contains("CVE-2024-1234"));
        assert!(!output.contains("## Vulnerability Report"));
        assert!(!output.contains("**Found"));
        assert!(!output.contains("### ⚠️Warning Found"));
    }

    #[test]
    fn test_render_baseline_footnote_present_when_count_positive() {
        let output = render_with_baseline(messages(), &report(vec![], vec![]), 3);
        assert!(output.contains("_Note: 3 previously-baselined finding(s) suppressed._"));
    }

    #[test]
    fn test_render_baseline_footnote_ja() {
        let output =
            render_with_baseline(Messages::for_locale(Locale::Ja), &report(vec![], vec![]), 2);
        assert!(
            output.contains("_注: ベースラインにより 2 件の既知の検出結果が抑制されています。_")
        );
        assert!(!output.contains("previously-baselined"));
    }

    #[test]
    fn test_render_baseline_footnote_before_attribution() {
        let output = render_with_baseline(messages(), &report(vec![], vec![]), 1);
        let footnote_pos = output
            .find("previously-baselined")
            .expect("footnote must be present");
        let attribution_pos = output
            .find(messages().label_osv_attribution)
            .expect("attribution must be present");
        assert!(footnote_pos < attribution_pos);
    }
}
