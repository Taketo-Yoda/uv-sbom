use crate::application::read_models::FreshReleaseReport;
use crate::i18n::Messages;

/// Renders the fresh releases section.
///
/// Callers MUST check `report.is_empty()` before calling this function and skip
/// the call entirely when empty — like the non-PyPI section, there is no
/// empty-state message here (a run with no fresh releases shows no section at
/// all), and this function does not guard against an empty report itself.
pub(in super::super) fn render(
    messages: &'static Messages,
    output: &mut String,
    report: &FreshReleaseReport,
) {
    output.push('\n');
    output.push_str(messages.section_fresh_releases);
    output.push_str("\n\n");
    output.push_str(&Messages::format(
        messages.summary_fresh_releases,
        &[
            &report.total_count().to_string(),
            &report.threshold_days.to_string(),
        ],
    ));
    output.push_str("\n\n");

    output.push_str(&format!(
        "| {} | {} | {} | {} | {} |\n",
        messages.col_package,
        messages.col_version,
        messages.col_type,
        messages.col_upload_date,
        messages.col_days_since_release,
    ));
    output.push_str(&super::super::table::make_separator(&[
        messages.col_package,
        messages.col_version,
        messages.col_type,
        messages.col_upload_date,
        messages.col_days_since_release,
    ]));

    for finding in &report.findings {
        let type_label = if finding.is_direct {
            messages.label_direct_deps
        } else {
            messages.label_transitive_deps
        };
        output.push_str(&format!(
            "| {} | {} | {} | {} | {} |\n",
            super::super::table::escape_markdown_table_cell(&finding.name),
            super::super::table::escape_markdown_table_cell(&finding.version),
            type_label,
            finding.upload_time.format("%Y-%m-%d"),
            finding.days_since_release,
        ));
    }
    output.push('\n');

    output.push_str(messages.note_fresh_releases);
    output.push('\n');
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::application::read_models::FreshReleaseView;
    use crate::i18n::{Locale, Messages};
    use chrono::{TimeZone, Utc};

    fn make_view(name: &str, version: &str, day: u32, days_since: u64) -> FreshReleaseView {
        FreshReleaseView {
            name: name.to_string(),
            version: version.to_string(),
            is_direct: false,
            upload_time: Utc.with_ymd_and_hms(2026, 12, day, 23, 59, 0).unwrap(),
            days_since_release: days_since,
        }
    }

    fn report(findings: Vec<FreshReleaseView>) -> FreshReleaseReport {
        FreshReleaseReport {
            findings,
            threshold_days: 7,
        }
    }

    fn render_with(locale: Locale, report: &FreshReleaseReport) -> String {
        let mut output = String::new();
        render(Messages::for_locale(locale), &mut output, report);
        output
    }

    #[test]
    fn test_section_rendered_en() {
        let output = render_with(
            Locale::En,
            &report(vec![
                make_view("requests", "2.33.0", 18, 2),
                make_view("httpx", "0.29.0", 14, 6),
            ]),
        );
        assert!(output.contains("## ⚠️ Fresh Releases"));
        assert!(output.contains(
            "2 locked package version(s) were published to PyPI within the last 7 day(s)."
        ));
        assert!(output
            .contains("| Package | Version | Type | Upload Date (UTC) | Days Since Release |"));
        assert!(output.contains("| requests | 2.33.0 | Transitive dependencies | 2026-12-18 | 2 |"));
        assert!(output.contains("| httpx | 0.29.0 | Transitive dependencies | 2026-12-14 | 6 |"));
        assert!(output.contains("> Newly published versions"));
    }

    #[test]
    fn test_section_rendered_ja() {
        let output = render_with(
            Locale::Ja,
            &report(vec![make_view("requests", "2.33.0", 18, 2)]),
        );
        assert!(output.contains("## ⚠️ 新規リリース"));
        assert!(output.contains(
            "ロックされた1件のパッケージバージョンが過去7日以内にPyPIで公開されています。"
        ));
        assert!(output.contains("| パッケージ | バージョン | 種別 | 公開日（UTC） | 経過日数 |"));
        assert!(output.contains("| requests | 2.33.0 | 間接依存パッケージ | 2026-12-18 | 2 |"));
        assert!(output.contains("> 公開されたばかりのバージョン"));
    }

    #[test]
    fn test_rows_keep_report_order() {
        let output = render_with(
            Locale::En,
            &report(vec![
                make_view("newest", "1.0.0", 19, 0),
                make_view("older", "1.0.0", 15, 4),
            ]),
        );
        let newest = output.find("| newest |").unwrap();
        let older = output.find("| older |").unwrap();
        assert!(newest < older);
    }

    #[test]
    fn test_zero_days_rendered_as_zero() {
        let output = render_with(Locale::En, &report(vec![make_view("pkg", "1.0.0", 20, 0)]));
        assert!(output.contains("| pkg | 1.0.0 | Transitive dependencies | 2026-12-20 | 0 |"));
    }

    #[test]
    fn test_threshold_from_report_used_in_summary() {
        let mut r = report(vec![make_view("pkg", "1.0.0", 19, 1)]);
        r.threshold_days = 3;
        let output = render_with(Locale::En, &r);
        assert!(output.contains("within the last 3 day(s)."));
    }

    #[test]
    fn test_table_cells_are_escaped() {
        let output = render_with(
            Locale::En,
            &report(vec![make_view("evil|pkg", "1.0.0", 19, 1)]),
        );
        assert!(!output.contains("| evil|pkg |"));
        assert!(output.contains("evil\\|pkg"));
    }

    #[test]
    fn test_type_column_direct_and_transitive() {
        let mut direct = make_view("direct-pkg", "1.0.0", 19, 1);
        direct.is_direct = true;
        let transitive = make_view("transitive-pkg", "2.0.0", 18, 2);

        let en = render_with(
            Locale::En,
            &report(vec![direct.clone(), transitive.clone()]),
        );
        assert!(en.contains("| direct-pkg | 1.0.0 | Direct dependencies | 2026-12-19 | 1 |"));
        assert!(
            en.contains("| transitive-pkg | 2.0.0 | Transitive dependencies | 2026-12-18 | 2 |")
        );

        let ja = render_with(Locale::Ja, &report(vec![direct, transitive]));
        assert!(ja.contains("| direct-pkg | 1.0.0 | 直接依存パッケージ | 2026-12-19 | 1 |"));
        assert!(ja.contains("| transitive-pkg | 2.0.0 | 間接依存パッケージ | 2026-12-18 | 2 |"));
    }
}
