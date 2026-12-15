//! Main table of the Vulnerability Resolution Guide: one row per vulnerable
//! transitive package, with optional "Recommended Action" and exploitability columns.

use crate::adapters::outbound::formatters::version_jump_label::version_jump_label;
use crate::application::read_models::{
    ResolutionEntryView, ResolutionGuideView, UpgradeRecommendationView,
};
use crate::i18n::Messages;

/// Renders the table header and one row per entry, followed by a blank line.
pub(super) fn render(
    messages: &'static Messages,
    output: &mut String,
    guide: &ResolutionGuideView,
    upgrade_recommendations: Option<&UpgradeRecommendationView>,
) {
    let show_exploitability = guide.entries.iter().any(|e| e.epss_percentile.is_some());

    // Build column list — optional "Recommended Action" column included only when
    // upgrade_recommendations is provided.
    let mut columns: Vec<&str> = vec![
        messages.col_vulnerable_package,
        messages.col_current,
        messages.col_fixed_version,
        messages.col_severity,
        messages.col_introduced_by,
    ];
    if upgrade_recommendations.is_some() {
        columns.push(messages.col_recommended_action);
    }
    columns.push(messages.col_vuln_id);
    if show_exploitability {
        columns.push(messages.col_exploited_kev);
        columns.push(messages.col_epss);
    }

    output.push_str(&format!("| {} |\n", columns.join(" | ")));
    output.push_str(&super::super::super::table::make_separator(&columns));

    for entry in &guide.entries {
        let fixed = fixed_version_cell(messages, entry);
        let severity_emoji = entry.severity.emoji();

        let introduced_by = entry
            .introduced_by
            .iter()
            .map(|ib| format!("{} ({})", ib.package_name, ib.version))
            .collect::<Vec<_>>()
            .join(", ");

        // Compute the optional action cell before building the row.
        let action = upgrade_recommendations.map(|recommendations| {
            super::super::super::helpers::find_upgrade_action(
                messages,
                recommendations,
                &entry.vulnerability_id,
                &entry.introduced_by,
            )
        });

        let mut cells: Vec<String> = vec![
            super::super::super::table::escape_markdown_table_cell(&entry.vulnerable_package),
            super::super::super::table::escape_markdown_table_cell(&entry.current_version),
            super::super::super::table::escape_markdown_table_cell(&fixed),
            format!("{} {}", severity_emoji, entry.severity.as_str()),
            super::super::super::table::escape_markdown_table_cell(&introduced_by),
        ];
        if let Some(ref act) = action {
            cells.push(super::super::super::table::escape_markdown_table_cell(act));
        }
        cells.push(super::super::super::links::vulnerability_id_to_link(
            &entry.vulnerability_id,
        ));
        if show_exploitability {
            let kev_display = entry
                .in_kev
                .map_or("-", |kev| if kev { "Yes" } else { "No" });
            let epss_display = entry
                .epss_percentile
                .map(super::super::super::vuln_render::format_epss_percentile)
                .unwrap_or_else(|| "-".to_string());
            cells.push(kev_display.to_string());
            cells.push(epss_display);
        }

        output.push_str(&format!("| {} |\n", cells.join(" | ")));
    }
    output.push('\n');
}

/// Fixed Version cell text: the fixed version followed by its localized version
/// jump label (e.g. `2.0.7 (major)`), the bare version when there is no label, or
/// `N/A` when there is no fixed version. Not yet escaped for the table.
fn fixed_version_cell(messages: &Messages, entry: &ResolutionEntryView) -> String {
    match (entry.fixed_version.as_deref(), entry.version_jump) {
        (Some(version), Some(jump)) => {
            format!("{} ({})", version, version_jump_label(messages, jump))
        }
        (Some(version), None) => version.to_string(),
        (None, _) => "N/A".to_string(),
    }
}

#[cfg(test)]
mod tests {
    use super::super::test_support::create_test_read_model;
    use crate::application::ports::SbomFormatter;
    use crate::application::read_models::{
        IntroducedByView, ResolutionEntryView, ResolutionGuideView, SeverityView, UpgradeEntryView,
        UpgradeRecommendationView, VersionJumpView,
    };
    use crate::i18n::{Locale, Messages};

    #[test]
    fn test_render_resolution_guide_with_entries() {
        let mut model = create_test_read_model();
        model.resolution_guide = Some(ResolutionGuideView {
            entries: vec![ResolutionEntryView {
                vulnerable_package: "urllib3".to_string(),
                current_version: "1.26.15".to_string(),
                fixed_version: Some(">= 2.0.7".to_string()),
                version_jump: None,
                severity: SeverityView::High,
                vulnerability_id: "CVE-2024-XXXXX".to_string(),
                introduced_by: vec![IntroducedByView {
                    package_name: "requests".to_string(),
                    version: "2.31.0".to_string(),
                }],
                dependency_chains: vec![],
                epss_percentile: None,
                in_kev: None,
            }],
        });

        let formatter = crate::adapters::outbound::formatters::MarkdownFormatter::new(Locale::En);
        let markdown = formatter.format(&model).unwrap();

        assert!(markdown.contains("## Vulnerability Resolution Guide"));
        assert!(markdown.contains("urllib3"));
        assert!(markdown.contains("1.26.15"));
        assert!(markdown.contains(">= 2.0.7"));
        assert!(markdown.contains("🟠 HIGH"));
        assert!(markdown.contains("requests \\(2.31.0\\)"));
        assert!(
            markdown.contains("[CVE-2024-XXXXX](https://nvd.nist.gov/vuln/detail/CVE-2024-XXXXX)")
        );
    }
    #[test]
    fn test_render_resolution_guide_multiple_introduced_by() {
        let mut model = create_test_read_model();
        model.resolution_guide = Some(ResolutionGuideView {
            entries: vec![ResolutionEntryView {
                vulnerable_package: "certifi".to_string(),
                current_version: "2023.7.22".to_string(),
                fixed_version: Some(">= 2024.2.2".to_string()),
                version_jump: None,
                severity: SeverityView::High,
                vulnerability_id: "CVE-2024-YYYYY".to_string(),
                introduced_by: vec![
                    IntroducedByView {
                        package_name: "requests".to_string(),
                        version: "2.31.0".to_string(),
                    },
                    IntroducedByView {
                        package_name: "httpx".to_string(),
                        version: "0.25.0".to_string(),
                    },
                ],
                dependency_chains: vec![],
                epss_percentile: None,
                in_kev: None,
            }],
        });

        let formatter = crate::adapters::outbound::formatters::MarkdownFormatter::new(Locale::En);
        let markdown = formatter.format(&model).unwrap();

        assert!(markdown.contains("requests \\(2.31.0\\), httpx \\(0.25.0\\)"));
    }
    #[test]
    fn test_resolution_guide_ghsa_link() {
        let mut model = create_test_read_model();
        model.resolution_guide = Some(ResolutionGuideView {
            entries: vec![ResolutionEntryView {
                vulnerable_package: "urllib3".to_string(),
                current_version: "1.26.15".to_string(),
                fixed_version: None,
                version_jump: None,
                severity: SeverityView::Medium,
                vulnerability_id: "GHSA-abcd-efgh-ijkl".to_string(),
                introduced_by: vec![IntroducedByView {
                    package_name: "requests".to_string(),
                    version: "2.31.0".to_string(),
                }],
                dependency_chains: vec![],
                epss_percentile: None,
                in_kev: None,
            }],
        });

        let formatter = crate::adapters::outbound::formatters::MarkdownFormatter::new(Locale::En);
        let markdown = formatter.format(&model).unwrap();

        assert!(markdown
            .contains("[GHSA-abcd-efgh-ijkl](https://github.com/advisories/GHSA-abcd-efgh-ijkl)"));
        assert!(markdown.contains("N/A")); // fixed_version is None
    }
    #[test]
    fn test_render_resolution_guide_with_upgradable_recommendation() {
        let mut model = create_test_read_model();
        model.resolution_guide = Some(ResolutionGuideView {
            entries: vec![ResolutionEntryView {
                vulnerable_package: "urllib3".to_string(),
                current_version: "1.26.15".to_string(),
                fixed_version: Some(">= 2.0.7".to_string()),
                version_jump: None,
                severity: SeverityView::High,
                vulnerability_id: "CVE-2024-XXXXX".to_string(),
                introduced_by: vec![IntroducedByView {
                    package_name: "requests".to_string(),
                    version: "2.31.0".to_string(),
                }],
                dependency_chains: vec![],
                epss_percentile: None,
                in_kev: None,
            }],
        });
        model.upgrade_recommendations = Some(UpgradeRecommendationView {
            entries: vec![UpgradeEntryView::Upgradable {
                direct_dep: "requests".to_string(),
                target_version: "2.32.3".to_string(),
                transitive_dep: "urllib3".to_string(),
                resolved_version: "2.2.1".to_string(),
                vulnerability_id: "CVE-2024-XXXXX".to_string(),
                version_jump: None,
            }],
        });

        let formatter = crate::adapters::outbound::formatters::MarkdownFormatter::new(Locale::En);
        let markdown = formatter.format(&model).unwrap();

        assert!(markdown.contains("Recommended Action"));
        assert!(markdown.contains("⬆️ Upgrade requests → 2.32.3 \\(resolves urllib3 to 2.2.1\\)"));
    }
    #[test]
    fn test_render_resolution_guide_with_unresolvable_recommendation() {
        let mut model = create_test_read_model();
        model.resolution_guide = Some(ResolutionGuideView {
            entries: vec![ResolutionEntryView {
                vulnerable_package: "idna".to_string(),
                current_version: "3.6".to_string(),
                fixed_version: Some(">= 3.7".to_string()),
                version_jump: None,
                severity: SeverityView::Medium,
                vulnerability_id: "GHSA-ZZZZZ".to_string(),
                introduced_by: vec![IntroducedByView {
                    package_name: "httpx".to_string(),
                    version: "0.25.0".to_string(),
                }],
                dependency_chains: vec![],
                epss_percentile: None,
                in_kev: None,
            }],
        });
        model.upgrade_recommendations = Some(UpgradeRecommendationView {
            entries: vec![UpgradeEntryView::Unresolvable {
                direct_dep_name: "httpx".to_string(),
                transitive_dep_name: "idna".to_string(),
                fixed_version: "3.7".to_string(),
                reason: "latest httpx still pins idna < 3.7".to_string(),
                vulnerability_id: "GHSA-ZZZZZ".to_string(),
                constraint_suggestion: None,
            }],
        });

        let formatter = crate::adapters::outbound::formatters::MarkdownFormatter::new(Locale::En);
        let markdown = formatter.format(&model).unwrap();

        assert!(markdown.contains("Recommended Action"));
        assert!(markdown.contains("⚠️ Cannot resolve: latest httpx still pins idna \\< 3.7"));
    }
    #[test]
    fn test_render_resolution_guide_with_simulation_failed() {
        let mut model = create_test_read_model();
        model.resolution_guide = Some(ResolutionGuideView {
            entries: vec![ResolutionEntryView {
                vulnerable_package: "urllib3".to_string(),
                current_version: "1.26.15".to_string(),
                fixed_version: None,
                version_jump: None,
                severity: SeverityView::High,
                vulnerability_id: "CVE-2024-XXXXX".to_string(),
                introduced_by: vec![IntroducedByView {
                    package_name: "requests".to_string(),
                    version: "2.31.0".to_string(),
                }],
                dependency_chains: vec![],
                epss_percentile: None,
                in_kev: None,
            }],
        });
        model.upgrade_recommendations = Some(UpgradeRecommendationView {
            entries: vec![UpgradeEntryView::SimulationFailed {
                direct_dep: "requests".to_string(),
                error: "dependency resolution timed out".to_string(),
            }],
        });

        let formatter = crate::adapters::outbound::formatters::MarkdownFormatter::new(Locale::En);
        let markdown = formatter.format(&model).unwrap();

        assert!(markdown.contains("Recommended Action"));
        assert!(markdown.contains("❓ Could not analyze: dependency resolution timed out"));
    }
    #[test]
    fn test_render_unresolvable_with_verified_constraint_suggestion() {
        use crate::application::read_models::{ConstraintOutcomeView, ConstraintSuggestionView};

        let mut model = create_test_read_model();
        model.resolution_guide = Some(ResolutionGuideView {
            entries: vec![ResolutionEntryView {
                vulnerable_package: "idna".to_string(),
                current_version: "3.6".to_string(),
                fixed_version: Some(">= 3.7".to_string()),
                version_jump: None,
                severity: SeverityView::Medium,
                vulnerability_id: "GHSA-ZZZZZ".to_string(),
                introduced_by: vec![IntroducedByView {
                    package_name: "httpx".to_string(),
                    version: "0.25.0".to_string(),
                }],
                dependency_chains: vec![],
                epss_percentile: None,
                in_kev: None,
            }],
        });
        model.upgrade_recommendations = Some(UpgradeRecommendationView {
            entries: vec![UpgradeEntryView::Unresolvable {
                direct_dep_name: "httpx".to_string(),
                transitive_dep_name: "idna".to_string(),
                fixed_version: "3.7".to_string(),
                reason: "latest httpx still pins idna < 3.7".to_string(),
                vulnerability_id: "GHSA-ZZZZZ".to_string(),
                constraint_suggestion: Some(ConstraintSuggestionView {
                    package_name: "idna".to_string(),
                    min_version: "3.7".to_string(),
                    outcome: ConstraintOutcomeView::Verified {
                        resolved_version: "3.10".to_string(),
                    },
                }),
            }],
        });

        let formatter = crate::adapters::outbound::formatters::MarkdownFormatter::new(Locale::En);
        let markdown = formatter.format(&model).unwrap();

        assert!(markdown.contains("⚠️ Cannot resolve:"));
        assert!(markdown.contains("💡 Workaround:"));
        assert!(markdown.contains("idna\\>=3.7"));
        assert!(markdown.contains("constraint-dependencies"));
        assert!(markdown.contains("verified: resolves to 3.10"));
    }
    #[test]
    fn test_render_unresolvable_with_verified_constraint_suggestion_ja() {
        use crate::application::read_models::{ConstraintOutcomeView, ConstraintSuggestionView};

        let mut model = create_test_read_model();
        model.resolution_guide = Some(ResolutionGuideView {
            entries: vec![ResolutionEntryView {
                vulnerable_package: "idna".to_string(),
                current_version: "3.6".to_string(),
                fixed_version: Some(">= 3.7".to_string()),
                version_jump: None,
                severity: SeverityView::Medium,
                vulnerability_id: "GHSA-ZZZZZ".to_string(),
                introduced_by: vec![IntroducedByView {
                    package_name: "httpx".to_string(),
                    version: "0.25.0".to_string(),
                }],
                dependency_chains: vec![],
                epss_percentile: None,
                in_kev: None,
            }],
        });
        model.upgrade_recommendations = Some(UpgradeRecommendationView {
            entries: vec![UpgradeEntryView::Unresolvable {
                direct_dep_name: "httpx".to_string(),
                transitive_dep_name: "idna".to_string(),
                fixed_version: "3.7".to_string(),
                reason: "latest httpx still pins idna < 3.7".to_string(),
                vulnerability_id: "GHSA-ZZZZZ".to_string(),
                constraint_suggestion: Some(ConstraintSuggestionView {
                    package_name: "idna".to_string(),
                    min_version: "3.7".to_string(),
                    outcome: ConstraintOutcomeView::Verified {
                        resolved_version: "3.10".to_string(),
                    },
                }),
            }],
        });

        let formatter = crate::adapters::outbound::formatters::MarkdownFormatter::new(Locale::Ja);
        let markdown = formatter.format(&model).unwrap();

        assert!(markdown.contains("⚠️ 解決不可:"));
        assert!(markdown.contains("💡 回避策:"));
        assert!(markdown.contains("idna\\>=3.7"));
        assert!(markdown.contains("検証済み: 3.10に解決"));
    }
    #[test]
    fn test_render_unresolvable_with_does_not_resolve_constraint() {
        use crate::application::read_models::{ConstraintOutcomeView, ConstraintSuggestionView};

        let mut model = create_test_read_model();
        model.resolution_guide = Some(ResolutionGuideView {
            entries: vec![ResolutionEntryView {
                vulnerable_package: "idna".to_string(),
                current_version: "3.6".to_string(),
                fixed_version: Some(">= 3.7".to_string()),
                version_jump: None,
                severity: SeverityView::Medium,
                vulnerability_id: "GHSA-ZZZZZ".to_string(),
                introduced_by: vec![IntroducedByView {
                    package_name: "httpx".to_string(),
                    version: "0.25.0".to_string(),
                }],
                dependency_chains: vec![],
                epss_percentile: None,
                in_kev: None,
            }],
        });
        model.upgrade_recommendations = Some(UpgradeRecommendationView {
            entries: vec![UpgradeEntryView::Unresolvable {
                direct_dep_name: "httpx".to_string(),
                transitive_dep_name: "idna".to_string(),
                fixed_version: "3.7".to_string(),
                reason: "latest httpx still pins idna < 3.7".to_string(),
                vulnerability_id: "GHSA-ZZZZZ".to_string(),
                constraint_suggestion: Some(ConstraintSuggestionView {
                    package_name: "idna".to_string(),
                    min_version: "3.7".to_string(),
                    outcome: ConstraintOutcomeView::DoesNotResolve {
                        reason: "constraint resolves idna to 3.6".to_string(),
                    },
                }),
            }],
        });

        let formatter = crate::adapters::outbound::formatters::MarkdownFormatter::new(Locale::En);
        let markdown = formatter.format(&model).unwrap();

        assert!(markdown.contains("⚠️ Cannot resolve:"));
        assert!(markdown.contains("💡 Tried constraint"));
        assert!(markdown.contains("does not resolve: constraint resolves idna to 3.6"));
    }
    #[test]
    fn test_render_unresolvable_with_simulation_failed_constraint() {
        use crate::application::read_models::{ConstraintOutcomeView, ConstraintSuggestionView};

        let mut model = create_test_read_model();
        model.resolution_guide = Some(ResolutionGuideView {
            entries: vec![ResolutionEntryView {
                vulnerable_package: "idna".to_string(),
                current_version: "3.6".to_string(),
                fixed_version: Some(">= 3.7".to_string()),
                version_jump: None,
                severity: SeverityView::Medium,
                vulnerability_id: "GHSA-ZZZZZ".to_string(),
                introduced_by: vec![IntroducedByView {
                    package_name: "httpx".to_string(),
                    version: "0.25.0".to_string(),
                }],
                dependency_chains: vec![],
                epss_percentile: None,
                in_kev: None,
            }],
        });
        model.upgrade_recommendations = Some(UpgradeRecommendationView {
            entries: vec![UpgradeEntryView::Unresolvable {
                direct_dep_name: "httpx".to_string(),
                transitive_dep_name: "idna".to_string(),
                fixed_version: "3.7".to_string(),
                reason: "latest httpx still pins idna < 3.7".to_string(),
                vulnerability_id: "GHSA-ZZZZZ".to_string(),
                constraint_suggestion: Some(ConstraintSuggestionView {
                    package_name: "idna".to_string(),
                    min_version: "3.7".to_string(),
                    outcome: ConstraintOutcomeView::SimulationFailed {
                        error: "uv lock timed out".to_string(),
                    },
                }),
            }],
        });

        let formatter = crate::adapters::outbound::formatters::MarkdownFormatter::new(Locale::En);
        let markdown = formatter.format(&model).unwrap();

        assert!(markdown.contains("⚠️ Cannot resolve:"));
        assert!(markdown.contains("⚠️ Could not verify constraint"));
        assert!(markdown.contains("uv lock timed out"));
    }
    #[test]
    fn test_render_resolution_guide_no_recommendations_omits_column() {
        let mut model = create_test_read_model();
        model.resolution_guide = Some(ResolutionGuideView {
            entries: vec![ResolutionEntryView {
                vulnerable_package: "urllib3".to_string(),
                current_version: "1.26.15".to_string(),
                fixed_version: Some(">= 2.0.7".to_string()),
                version_jump: None,
                severity: SeverityView::High,
                vulnerability_id: "CVE-2024-XXXXX".to_string(),
                introduced_by: vec![IntroducedByView {
                    package_name: "requests".to_string(),
                    version: "2.31.0".to_string(),
                }],
                dependency_chains: vec![],
                epss_percentile: None,
                in_kev: None,
            }],
        });
        // upgrade_recommendations is None (default in test model)

        let formatter = crate::adapters::outbound::formatters::MarkdownFormatter::new(Locale::En);
        let markdown = formatter.format(&model).unwrap();

        assert!(!markdown.contains("Recommended Action"));
        assert!(markdown.contains("## Vulnerability Resolution Guide"));
    }

    /// Direct `render` test (unlike the formatter-based tests above), so it does
    /// not depend on `SbomReadModel`.
    #[test]
    fn test_render_upgradable_recommendation_ja() {
        let guide = ResolutionGuideView {
            entries: vec![ResolutionEntryView {
                vulnerable_package: "urllib3".to_string(),
                current_version: "1.26.15".to_string(),
                fixed_version: Some(">= 2.0.7".to_string()),
                version_jump: None,
                severity: SeverityView::High,
                vulnerability_id: "CVE-2024-XXXXX".to_string(),
                introduced_by: vec![IntroducedByView {
                    package_name: "requests".to_string(),
                    version: "2.31.0".to_string(),
                }],
                dependency_chains: vec![],
                epss_percentile: None,
                in_kev: None,
            }],
        };
        let recommendations = UpgradeRecommendationView {
            entries: vec![UpgradeEntryView::Upgradable {
                direct_dep: "requests".to_string(),
                target_version: "2.32.3".to_string(),
                transitive_dep: "urllib3".to_string(),
                resolved_version: "2.2.1".to_string(),
                vulnerability_id: "CVE-2024-XXXXX".to_string(),
                version_jump: None,
            }],
        };

        let mut output = String::new();
        super::super::render(
            Messages::for_locale(Locale::Ja),
            &mut output,
            &guide,
            Some(&recommendations),
        );

        assert!(output.contains("推奨アクション"));
        assert!(output.contains("⬆️ requestsを2.32.3にアップグレード（urllib3が2.2.1に解決）"));
        assert!(!output.contains("⬆️ Upgrade"));
    }
    fn version_jump_entry(
        fixed_version: Option<&str>,
        version_jump: Option<VersionJumpView>,
    ) -> ResolutionEntryView {
        ResolutionEntryView {
            vulnerable_package: "urllib3".to_string(),
            current_version: "1.26.5".to_string(),
            fixed_version: fixed_version.map(str::to_string),
            version_jump,
            severity: SeverityView::High,
            vulnerability_id: "CVE-2023-43804".to_string(),
            introduced_by: vec![IntroducedByView {
                package_name: "requests".to_string(),
                version: "2.28.0".to_string(),
            }],
            dependency_chains: vec![],
            epss_percentile: None,
            in_kev: None,
        }
    }
    #[test]
    fn test_render_resolution_guide_version_jump_label_en() {
        let mut model = create_test_read_model();
        model.resolution_guide = Some(ResolutionGuideView {
            entries: vec![version_jump_entry(
                Some("2.0.7"),
                Some(VersionJumpView::Major),
            )],
        });

        let markdown = crate::adapters::outbound::formatters::MarkdownFormatter::new(Locale::En)
            .format(&model)
            .unwrap();

        assert!(markdown.contains("| urllib3 | 1.26.5 | 2.0.7 \\(major\\) |"));
    }
    #[test]
    fn test_render_resolution_guide_version_jump_label_ja() {
        let mut model = create_test_read_model();
        model.resolution_guide = Some(ResolutionGuideView {
            entries: vec![version_jump_entry(
                Some("1.26.18"),
                Some(VersionJumpView::Patch),
            )],
        });

        let markdown = crate::adapters::outbound::formatters::MarkdownFormatter::new(Locale::Ja)
            .format(&model)
            .unwrap();

        assert!(markdown.contains("| urllib3 | 1.26.5 | 1.26.18 \\(パッチ\\) |"));
    }
    #[test]
    fn test_render_resolution_guide_without_version_jump_has_no_label() {
        let mut model = create_test_read_model();
        model.resolution_guide = Some(ResolutionGuideView {
            entries: vec![
                version_jump_entry(Some("2024.2.2"), None),
                version_jump_entry(None, None),
            ],
        });

        let markdown = crate::adapters::outbound::formatters::MarkdownFormatter::new(Locale::En)
            .format(&model)
            .unwrap();

        assert!(markdown.contains("| urllib3 | 1.26.5 | 2024.2.2 |"));
        assert!(markdown.contains("| urllib3 | 1.26.5 | N/A |"));
        assert!(!markdown.contains("(major)"));
        assert!(!markdown.contains("(minor)"));
        assert!(!markdown.contains("(patch)"));
    }
}
