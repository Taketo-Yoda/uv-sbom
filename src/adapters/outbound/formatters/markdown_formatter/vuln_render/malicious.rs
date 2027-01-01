//! Block for OSV malicious-package (`MAL-`) advisories.

use crate::application::read_models::VulnerabilityView;
use crate::i18n::Messages;
use std::collections::HashSet;

/// Renders the block for OSV malicious-package (`MAL-`) advisories.
///
/// Severity, CVSS and EPSS/KEV are omitted: malware has no meaningful score,
/// and showing "NONE" would understate it.
pub(super) fn render_malicious_vulnerabilities(
    messages: &'static Messages,
    verified_packages: Option<&HashSet<String>>,
    output: &mut String,
    vulns: &[&VulnerabilityView],
) {
    output.push_str(messages.warn_malicious_found);
    output.push_str("\n\n");
    output.push_str(messages.action_remove_malicious);
    output.push_str("\n\n");

    output.push_str(&format!(
        "| {} | {} | {} | {} |\n",
        messages.col_package,
        messages.col_current_version,
        messages.col_vuln_id,
        messages.col_description,
    ));
    output.push_str(&super::super::table::make_separator(&[
        messages.col_package,
        messages.col_current_version,
        messages.col_vuln_id,
        messages.col_description,
    ]));

    for vuln in vulns {
        output.push_str(&format!(
            "| {} | {} | {} | {} |\n",
            super::super::links::format_package_name(
                &vuln.affected_component_name,
                verified_packages
            ),
            super::super::table::escape_markdown_table_cell(&vuln.affected_version),
            super::super::links::vulnerability_id_to_link(&vuln.id),
            advisory_summary_cell(vuln.description.as_deref()),
        ));
    }
    output.push('\n');
}

/// Formats an untrusted OSV advisory summary as a single Markdown table cell.
///
/// Whitespace runs (including tabs) collapse to one space, and whitespace-only
/// text renders as `-`. The text is collapsed before it is truncated, so the
/// length limit applies to the collapsed text, and truncated before it is
/// escaped, so truncation cannot split an escaped `\|`.
fn advisory_summary_cell(summary: Option<&str>) -> String {
    let normalized = summary
        .map(|s| s.split_whitespace().collect::<Vec<_>>().join(" "))
        .unwrap_or_default();
    if normalized.is_empty() {
        return "-".to_string();
    }
    let truncated = super::super::table::truncate_for_table(
        &normalized,
        super::super::table::ADVISORY_SUMMARY_MAX_LEN,
    );
    super::super::table::escape_markdown_table_cell(&truncated)
}

#[cfg(test)]
mod tests {
    use super::super::test_support::{make_vuln, messages, render, report};
    use super::*;
    use crate::application::read_models::{SeverityView, VulnerabilityReportView};
    use crate::i18n::{Locale, Messages};

    #[test]
    fn test_render_malicious_block_en() {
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

        assert!(output.contains(
            "### 🚨Alert Malicious packages detected.\n\n\
Remove these packages and rotate any credentials they may have accessed.\n\n\
| Package | Current Version | Vulnerability ID | Description |\n\
|---------|-----------------|------------------|-------------|\n\
| [evil-pkg](https://pypi.org/project/evil-pkg/) | 1.0.0 | [MAL-2024-1234](https://osv.dev/vulnerability/MAL-2024-1234) | - |\n"
        ));
        assert!(!output.contains("NONE"));
    }

    #[test]
    fn test_render_malicious_block_ja() {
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

        let ja = Messages::for_locale(Locale::Ja);
        let output = render(ja, &vulns);

        assert!(output.contains("### 🚨危険 悪意のあるパッケージが検出されました。"));
        assert!(output.contains(
            "このパッケージを削除し、アクセスされた可能性のある認証情報をすべてローテーションしてください。"
        ));
        assert!(output.contains("[MAL-2024-1234](https://osv.dev/vulnerability/MAL-2024-1234)"));
        assert!(!output.contains(ja.warn_no_vuln_above_threshold));
    }

    fn malicious_with_summary(summary: &str) -> VulnerabilityReportView {
        let mut vuln = make_vuln(
            "MAL-2024-1234",
            "evil-pkg",
            "1.0.0",
            SeverityView::None,
            true,
            None,
        );
        vuln.description = Some(summary.to_string());
        report(vec![vuln], vec![])
    }

    #[test]
    fn test_render_malicious_block_shows_summary_en() {
        let output = render(
            messages(),
            &malicious_with_summary("Malicious code in evil-pkg (PyPI)"),
        );

        assert!(output.contains(
            "| [evil-pkg](https://pypi.org/project/evil-pkg/) | 1.0.0 | \
[MAL-2024-1234](https://osv.dev/vulnerability/MAL-2024-1234) | \
Malicious code in evil-pkg \\(PyPI\\) |\n"
        ));
    }

    #[test]
    fn test_render_malicious_block_shows_summary_ja() {
        let ja = Messages::for_locale(Locale::Ja);
        let output = render(
            ja,
            &malicious_with_summary("Malicious code in evil-pkg (PyPI)"),
        );

        assert!(output.contains("| パッケージ | "));
        assert!(output.contains(" | 説明 |\n"));
        assert!(output.contains(" | Malicious code in evil-pkg \\(PyPI\\) |\n"));
    }

    #[test]
    fn test_advisory_summary_cell_none_is_dash() {
        assert_eq!(advisory_summary_cell(None), "-");
    }

    #[test]
    fn test_advisory_summary_cell_whitespace_only_is_dash() {
        assert_eq!(advisory_summary_cell(Some(" \r\n\t ")), "-");
    }

    #[test]
    fn test_advisory_summary_cell_escapes_pipes_and_line_breaks() {
        assert_eq!(advisory_summary_cell(Some("a|b\nc\r\nd")), "a\\|b c d");
    }

    #[test]
    fn test_render_malicious_block_summary_keeps_row_on_one_line() {
        let output = render(messages(), &malicious_with_summary("a|b\nc\r\nd"));

        let row = output
            .lines()
            .find(|line| line.contains("MAL-2024-1234"))
            .unwrap();
        assert!(row.ends_with(" | a\\|b c d |"));
        assert!(!output.contains('\r'));
    }

    #[test]
    fn test_advisory_summary_cell_truncates_long_text() {
        let summary = "x".repeat(150);

        let cell = advisory_summary_cell(Some(&summary));

        assert_eq!(cell, format!("{}...", "x".repeat(100)));
    }

    #[test]
    fn test_advisory_summary_cell_truncation_does_not_split_escaped_pipe() {
        // The 100th character is a pipe: it is kept whole and escaped.
        let summary = format!("{}|{}", "x".repeat(99), "y".repeat(10));

        let cell = advisory_summary_cell(Some(&summary));

        assert_eq!(cell, format!("{}\\|...", "x".repeat(99)));
    }
}
