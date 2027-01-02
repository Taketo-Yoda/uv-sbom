//! Japanese (`Locale::Ja`) `--help` string table.

use super::HelpMessages;

/// Japanese `--help` strings (#1237), injected by `cli::build_command` when the
/// help locale is `ja`. Terms follow `.claude/conventions/docs-structure.md` →
/// "Terminology", as `JA_MESSAGES` does; flag names, values, examples and URLs
/// stay verbatim. Short help is one line without a trailing `。`, like the English
/// table; the two long-help notes are full sentences.
pub(super) static JA_HELP_MESSAGES: HelpMessages = HelpMessages {
    about: "uv で管理された Python プロジェクトの SBOM を生成します",
    usage_heading: "使い方",
    options_heading: "オプション",

    format: "出力形式: json, markdown, sarif（デフォルト: json、--incident モードでは markdown）",
    path: "プロジェクトディレクトリのパス（デフォルト: カレントディレクトリ）",
    output: "出力ファイルのパス（未指定の場合は stdout に出力）",
    exclude: "パターンに一致するパッケージを除外（ワイルドカード * 対応）。複数回指定可能: -e \"pkg-a\" -e \"debug-*\"",
    dry_run: "ネットワーク通信や出力生成を行わずに設定を検証",
    no_check_cve: "CVE 脆弱性チェックを無効化（デフォルトで有効）。脆弱性データは OSV (https://osv.dev) により CC-BY 4.0 で提供",
    severity_threshold: "脆弱性チェックの深刻度しきい値（low/medium/high/critical）",
    cvss_threshold: "脆弱性チェックの CVSS しきい値（0.0-10.0）",
    suggest_fix: "脆弱性のある間接依存パッケージのアップグレード経路を提案",
    verify_links: "ハイパーリンク生成前に PyPI リンクの存在を検証（ネットワークアクセスが必要、Markdown 形式のみ）",
    config: "設定ファイルのパスを明示的に指定（自動検出より優先）",
    no_config: "設定ファイルの自動検出を無効化（CLI フラグのみ使用）",
    ignore_cve: "無視する CVE ID（複数回指定可能）",
    check_license: "ポリシーに対するライセンスコンプライアンスをチェック（Markdown 形式のみ）",
    check_abandoned: "放置・メンテナンスされていないパッケージをチェック（しきい値日数以内にアップストリームのリリースなし）",
    abandoned_threshold_days: "放置パッケージ検出の非アクティブしきい値（日数、デフォルト: 730）",
    check_yanked: "PyPI で取り下げ（yanked）されたロック済みバージョンをチェック",
    check_fresh_releases: "過去 --fresh-release-days 日以内に PyPI で公開されたロック済みバージョンを警告",
    fresh_release_days: "--check-fresh-releases の経過日数しきい値（日数、デフォルト: 7）",
    check_non_pypi: "PyPI 以外のソース（git、パス、URL、プライベートレジストリ）からのパッケージをチェック",
    check_exploitability: "CVE 結果に EPSS スコアと CISA KEV ステータスを追加（CVE チェックが必要）",
    license_allow: "許可するライセンスパターン（カンマ区切り、--check-license が必要）。ワイルドカード対応: \"MIT,Apache-2.0,BSD-*\"",
    license_deny: "拒否するライセンスパターン（カンマ区切り、--check-license が必要）。ワイルドカード対応: \"GPL-*,AGPL-*\"",
    init: "uv-sbom.config.yml テンプレートファイルを生成",
    workspace: "すべてのワークスペースメンバーを分析（uv.lock に [manifest] を持つ uv ワークスペースのルートが必要）",
    diff: "現在の uv.lock をベースと比較（git ref、タグ、コミット SHA、または uv.lock ファイルのパス）",
    lang: "人間が読む形式の出力言語: en（デフォルト）または ja",
    exclude_groups: "指定した依存グループ経由でのみ到達可能なパッケージを除外（カンマ区切り）。例: --exclude-groups dev,test,lint",
    production_only: "デフォルト以外のすべての依存グループを除外（本番のみモード）。--exclude-groups <all-groups> と同等",
    target_python: "互換性チェックの対象 Python バージョン（PEP 440 形式、例: 3.13）",
    explain: "直接依存パッケージから指定パッケージまでの依存パスをトレース（Markdown 形式のみ）",
    baseline: "以前に受け入れた検出結果を抑制するための脆弱性ベースラインファイルのパス",
    update_baseline: "SBOM 生成後、現在のすべての脆弱性検出結果でベースラインファイルを更新",
    show_dependency_tree: "直接→間接の依存構造を ASCII ツリーで可視化（Markdown 形式のみ）",
    dependency_tree_depth: "依存関係ツリー可視化の最大深度（デフォルト: 3）",
    incident: "インシデント対応: 1つのアドバイザリ（GHSA-、PYSEC-、CVE-、OSV-、MAL- の ID）がこのプロジェクトに影響するか、修正がリリース済みか、実行すべきコマンドは何かを確認します。OSV に未登録のアドバイザリには、代わりにクォートしたパッケージ範囲を渡します。例: \"foo<2.3.2\" または \"foo>=2.0,<2.3.2\"（演算子は >=, <, <= のみ。< はシェルのリダイレクトになるためクォートが必要）。--format を指定しない限り Markdown で出力します。--workspace と併用すると、すべてのワークスペースメンバーを評価して1つの統合レポートを出力します。このモードでは設定ファイルの `format` と脆弱性・ライセンス・メンテナンスのチェック用キーは無視されます",

    check_minimum_elements: "最小要素プロファイルに対して SBOM を検証（cisa2026/bsi/cra）",
    export_vex: "SBOM の代わりに、設定ファイルの ignore_cves、--ignore-cve、--baseline の抑制情報から CycloneDX VEX JSON を出力（依存関係のスキャンは行いません）。標準出力、または --output に書き込みます",

    help: "ヘルプを表示（'--help' で詳細を表示）",
    help_long: "ヘルプを表示（'-h' で概要を表示）",
    version: "バージョンを表示",

    explain_note: "一回限りの診断クエリであり永続的なポリシー設定ではないため、意図的に設定ファイルのキーはありません（Issue #767 を参照）。",
    show_dependency_tree_note: "一回限りの可視化リクエストであり永続的なポリシー設定ではないため、意図的に設定ファイルのキーはありません（`--explain` と同じ理由、Issue #767 を参照）。",
};

#[cfg(test)]
mod tests {
    use super::*;
    use crate::i18n::Locale;

    #[test]
    fn test_help_for_locale_ja_returns_japanese_table() {
        let help = HelpMessages::for_locale(Locale::Ja);
        assert!(std::ptr::eq(help, &JA_HELP_MESSAGES));
        assert_eq!(help.usage_heading, "使い方");
        assert_eq!(help.options_heading, "オプション");
        assert_eq!(
            help.about,
            "uv で管理された Python プロジェクトの SBOM を生成します"
        );
        assert_eq!(
            help.severity_threshold,
            "脆弱性チェックの深刻度しきい値（low/medium/high/critical）"
        );
    }
}
