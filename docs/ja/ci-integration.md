# CI 連携

[メインページに戻る](../../README-JP.md)

uv-sbom は、構造化された終了コード、しきい値ベースの脆弱性ゲーティング、GitHub Actions と GitLab CI のすぐに使えるワークフロー例により、CI/CD パイプラインに統合できます。

## 目次

- [CI ワークフロー例](#ci-ワークフロー例)
- [GitHub Code Scanning 連携](#github-code-scanning-連携)
- [終了コード](#終了コード)
- [脆弱性・ライセンスチェック時の終了コード](#脆弱性ライセンスチェック時の終了コード)
- [よくあるエラーシナリオ](#よくあるエラーシナリオ)
- [スクリプトでの使用](#スクリプトでの使用)
- [エラーハンドリング](#エラーハンドリング)
- [トラブルシューティング](#トラブルシューティング)

---

## CI ワークフロー例

CI/CD パイプライン統合のために脆弱性しきい値を使用します。

```yaml
# GitHub Actions の例
- name: Generate SBOM
  run: uv-sbom --format markdown --output sbom.md

- name: Security Check (High and Critical only)
  run: uv-sbom --format markdown --severity-threshold high

- name: Security Check (CVSS >= 7.0)
  run: uv-sbom --format markdown --cvss-threshold 7.0
```

```yaml
# GitHub Actions - ライセンスコンプライアンスチェック
- name: License Compliance Check
  run: uv-sbom --check-license --format markdown

- name: Combined Security and License Check
  run: uv-sbom --check-license --severity-threshold high
```

```yaml
# GitHub Actions - 放置パッケージチェック
- name: Abandoned Package Detection
  run: uv-sbom --check-abandoned --format markdown
```

```yaml
# GitHub Actions - 取り下げバージョンチェック
- name: Yanked Version Detection
  run: uv-sbom --check-yanked --format markdown
```

```yaml
# GitLab CI の例
security_scan:
  script:
    - uv-sbom --format markdown --severity-threshold high
  allow_failure: false
```

注意事項
- 脆弱性の検出結果はすべての出力形式（Markdown、CycloneDX JSON、SARIF）に含まれます。
- OSV API へのクエリにはインターネット接続が必要です。
- `--dry-run` モードでは利用できません（ネットワーク操作をスキップ）。
- 内部パッケージが OSV API に送信されるのを防ぐには `--exclude` を使用してください。

出力例

脆弱性が見つかった場合、Markdown 出力に以下のようなセクションが追加されます。

```markdown
## Vulnerability Report

**⚠️ Security Issues Detected**

The following packages have known security vulnerabilities:

| Package | Current Version | Fixed Version | CVSS | Severity | CVE ID |
|---------|----------------|---------------|------|----------|--------|
| urllib3 | 2.0.0 | 2.0.7 | 9.8 | 🔴 CRITICAL | CVE-2023-45803 |
| requests | 2.28.0 | 2.31.0 | 7.5 | 🟠 HIGH | CVE-2023-32681 |

---

*Vulnerability data provided by [OSV](https://osv.dev) under CC-BY 4.0*
```

> 脆弱性レポートの脆弱性 ID（CVE、GHSA、PYSEC、RUSTSEC など）は `--verify-links` に関係なく常にハイパーリンクとしてレンダリングされます。これらの ID は OSV データベースから取得され、権威ある脆弱性データベース（NVD、GitHub Advisories、OSV.dev）にリンクしているため、リンク検証は不要です。

脆弱性が見つからない場合。

```markdown
## Vulnerability Report

**✅ No Known Vulnerabilities**

No security vulnerabilities were found in the scanned packages.

---

*Vulnerability data provided by [OSV](https://osv.dev) under CC-BY 4.0*
```

## GitHub Code Scanning 連携

`--format sarif` を指定すると、検出結果を [SARIF 2.1.0](https://docs.oasis-open.org/sarif/sarif/v2.1.0/sarif-v2.1.0.html) 形式のログとして出力します。このログを GitHub Code Scanning にアップロードすると、リポジトリの **Security** タブやプルリクエスト上でアラートとして確認できます。

```yaml
# .github/workflows/uv-sbom.yml
name: uv-sbom

on:
  push:
    branches: [main]
  pull_request:

jobs:
  scan:
    runs-on: ubuntu-latest
    permissions:
      contents: read
      security-events: write   # required to upload SARIF
    steps:
      - uses: actions/checkout@v7

      - uses: astral-sh/setup-uv@v10.4.2

      - name: Install uv-sbom
        run: uv tool install uv-sbom-bin

      - name: Scan dependencies
        run: uv-sbom --format sarif --output uv-sbom.sarif --check-license --check-yanked --check-abandoned

      - name: Upload to Code Scanning
        if: always()   # upload even when the scan step fails because of findings
        uses: github/codeql-action/upload-sarif@v4
        with:
          sarif_file: uv-sbom.sarif
          category: uv-sbom
```

SARIF ログには、コマンドラインまたは設定ファイルで有効にしたすべてのチェックの結果が含まれます。

### アップロードステップに `if: always()` が必要な理由

uv-sbom はしきい値を超える脆弱性、ライセンスポリシー違反、放置パッケージ、取り下げられたバージョンのいずれかを検出すると終了コード `1` を返し、脆弱性の詳細を取得できなかった場合は終了コード `3` を返します（[終了コード](#終了コード)を参照）。どちらの場合も SARIF ログは出力されます。このときスキャンのステップは失敗扱いになり、GitHub Actions は失敗したステップ以降のステップを実行しません。`if: always()` がないと、検出結果があるときに限ってアップロードされなくなります。

ジョブ自体は失敗のままなので、検出結果のあるプルリクエストは引き続きブロックされます。ジョブを失敗させずに結果だけをアップロードしたい場合は、代わりにスキャンのステップへ `continue-on-error: true` を追加します。

### 権限

アップロードには `security-events: write` が必要です。ワークフローで `permissions` を指定すると、指定しなかった権限はすべて `none` になります。そのため、`actions/checkout` 用に `contents: read` も指定します。

- Code Scanning はパブリックリポジトリで利用できます。プライベートリポジトリでは GitHub Code Security（GitHub Advanced Security）が必要です。
- フォークからのプルリクエストには読み取り専用のトークンが渡されるため、アップロードのステップは失敗します。

### ルール一覧

検出結果は1件ごとに SARIF の結果1件になります。各結果の `ruleId` と `level` は次のとおりです。

| ルール ID | レベル | タグ | 出力するチェック |
|-----------|--------|------|------------------|
| アドバイザリ ID（例：`GHSA-6q48-6c7w-9gw2`、`PYSEC-2024-60`、`MAL-...`） | `error`：Critical、High、悪意のあるパッケージ<br>`warning`：Medium、または詳細を取得できなかったもの<br>`note`：Low、または深刻度なし | `security` | CVE チェック（デフォルトで有効） |
| `uv-sbom/license-denied` | `error` | `license` | `--check-license` |
| `uv-sbom/license-unknown` | `license_policy.unknown: deny` のとき `error`<br>`license_policy.unknown: warn` のとき `warning` | `license` | `--check-license` |
| `uv-sbom/yanked-version` | `error` | `supply-chain` | `--check-yanked` |
| `uv-sbom/abandoned-package` | `note` | `maintenance` | `--check-abandoned` |
| `uv-sbom/python-incompatible` | `warning` | `compatibility` | `--target-python` |
| `uv-sbom/non-pypi-source` | `note` | `supply-chain` | `--check-non-pypi` |
| `uv-sbom/fresh-release` | `warning` | `supply-chain` | `--check-fresh-releases` |

- 脆弱性のルールにはアドバイザリ ID をそのまま使うため、アドバイザリ1件がルール1件になります。ルールの `helpUri` はアドバイザリのページにリンクし、`security-severity` には CVSS スコアがわかる場合にその値が入ります。GitHub はこのスコアから Critical、High、Medium、Low を表示します。
- `--check-exploitability` を指定すると、脆弱性の結果に `inKev` と `epssPercentile` のプロパティも付きます。
- `--severity-threshold` や `--cvss-threshold` を下回る脆弱性も出力されます。しきい値が影響するのは終了コードだけです。
- `--ignore-cve` やベースラインファイルで除外した脆弱性は出力されません。

### 位置情報とフィンガープリント

- すべての結果は `uv.lock` ファイル全体を指します。行番号は含まれないため、アラートからはファイル内の特定の行ではなくファイルそのものが開きます。
- 位置情報は `uv.lock` というパスだけで、GitHub はこれをリポジトリのルートからの相対パスとして扱います。プロジェクトがサブディレクトリにある場合（`--path sub/project`）、アラートはリポジトリ直下の `uv.lock` にリンクします。この問題は Issue [#1336](https://github.com/Taketo-Yoda/uv-sbom/issues/1336) で対応予定です。
- `partialFingerprints` は、ルール ID、パッケージ名、パッケージのバージョンから計算します。同じ検出結果は実行のたびに同じフィンガープリントになるため、GitHub は新しいアラートを作らずに既存のアラートを更新し、パッケージをアップグレードするとそのアラートを閉じます。
- メッセージとルールの説明は、`--lang` の設定にかかわらず常に英語です。そのため、アラートの文面は実行のたびに変わりません。

**結果の例**（`uv-sbom -p examples/sample-project --format sarif` の出力から抜粋）

```json
{
  "ruleId": "GHSA-6q48-6c7w-9gw2",
  "ruleIndex": 0,
  "level": "error",
  "message": {
    "text": "certifi 2024.8.30 is affected by GHSA-6q48-6c7w-9gw2. Fixed in 2026.10.18."
  },
  "locations": [
    {
      "physicalLocation": {
        "artifactLocation": {
          "uri": "uv.lock"
        }
      }
    }
  ],
  "partialFingerprints": {
    "primaryLocationLineHash": "c3191a7a0fe5c77ac6341c139c8b9dd49ae2f6a1cef089c72a6f2bfe4de07055"
  },
  "properties": {
    "tags": [
      "security"
    ],
    "security-severity": "9.1"
  }
}
```

### 非対応のモード

SARIF の出力は1つのプロジェクトを対象とします。`--workspace`、`--diff`、`--incident` と `--format sarif` を組み合わせると、エラーになり終了コード `2` を返します。

## 終了コード

uv-sbom は以下の終了コードを返します。

| 終了コード | 説明 | 例 |
|-----------|-------------|----------|
| 0 | 成功 | SBOM が正常に生成、しきい値を超える脆弱性なし、`--help` または `--version` の表示 |
| 1 | 脆弱性またはポリシー違反を検出 | しきい値を超える脆弱性を検出、ライセンスポリシー違反を検出、取り下げ済みパッケージを検出 |
| 2 | 無効なコマンドライン引数 | 不明なオプション、無効な引数型、不正な `--incident` アドバイザリ ID または範囲 |
| 3 | アプリケーションエラー | uv.lock ファイルの欠落、無効なプロジェクトパス、無効な除外パターン、ネットワークエラー、ファイル書き込みエラー、不明な `--incident` アドバイザリ ID、[不完全な脆弱性チェック](security-checks.md#不完全な脆弱性チェック) |
| 4 | 影響あり、修正未リリース（`--incident` のみ） | プロジェクトがアドバイザリの影響を受けるが、修正が PyPI でまだリリースされていないか修正が存在しない |

[`--check-fresh-releases`](security-checks.md#新規リリース検出) は警告のみで、終了コードを変えません。検出結果が新規リリースだけの場合、終了コードは `0` です。

## 脆弱性・ライセンスチェック時の終了コード

CVE またはライセンスチェック使用時、しきい値設定に基づいて終了コードの動作が変わります。

| シナリオ | 終了コード |
|----------|-----------|
| 脆弱性なし | 0 |
| 脆弱性あり（しきい値指定なし） | 1 |
| 脆弱性あり、すべてしきい値未満 | 0 |
| 脆弱性あり、一部がしきい値以上 | 1 |
| 脆弱性の詳細情報を取得できず、他のチェックはすべて合格 | 3 |
| ライセンスポリシー違反を検出 | 1 |
| 組み合わせ：いずれかのチェックが失敗 | 1 |
| 組み合わせ：両方のチェックが合格 | 0 |

例
```bash
# High/Critical の脆弱性がなければ 0 を返す（Low/Medium があっても）
uv-sbom --format markdown --severity-threshold high

# CVSS >= 7.0 の脆弱性がなければ 0 を返す
uv-sbom --format markdown --cvss-threshold 7.0
```

## よくあるエラーシナリオ

終了コード 3：アプリケーションエラー
```bash
# uv.lock ファイルの欠落
$ uv-sbom --path /path/without/uv-lock
❌ An error occurred:
uv.lock file not found: /path/without/uv-lock/uv.lock
# 終了コード: 3

# 無効な除外パターン（空）
$ uv-sbom -e ""
❌ An error occurred:
Exclusion pattern cannot be empty
# 終了コード: 3

# 無効な除外パターン（無効な文字）
$ uv-sbom -e "pkg;name"
❌ An error occurred:
Exclusion pattern contains invalid character ';' in pattern 'pkg;name'
# 終了コード: 3

# 存在しないプロジェクトパス
$ uv-sbom --path /nonexistent
❌ An error occurred:
Invalid project path: /nonexistent
# 終了コード: 3
```

終了コード 2：CLI 引数エラー
```bash
# 不明なオプション
$ uv-sbom --unknown-option
error: unexpected argument '--unknown-option' found
# 終了コード: 2

# 無効な format 値
$ uv-sbom --format invalid
error: invalid value 'invalid' for '--format <FORMAT>'
# 終了コード: 2
```

## スクリプトでの使用

```bash
#!/bin/bash

uv-sbom --format json --output sbom.json

case $? in
  0)
    echo "SBOM generated successfully"
    ;;
  1)
    echo "Vulnerabilities detected above threshold"
    exit 1
    ;;
  2)
    echo "Invalid command-line arguments"
    exit 2
    ;;
  3)
    echo "Application error occurred"
    exit 3
    ;;
esac
```

## エラーハンドリング

uv-sbom は有用な提案を含む詳細なエラーメッセージを提供します。

- uv.lock ファイルの欠落：修正方法に関する明確なメッセージと提案
- 無効なプロジェクトパス：処理前にディレクトリの存在を検証
- ライセンス取得の失敗：失敗したリクエストを最大3回リトライし、処理を継続
- ファイル書き込みエラー：ディレクトリの存在と権限をチェック
- 進捗追跡：ライセンス情報取得中にリアルタイムの進捗を表示

エラーメッセージの例。
```
❌ An error occurred:

uv.lock file not found: /path/to/project/uv.lock

💡 Hint: uv.lock file does not exist in project directory "/path/to/project".
   Please run in the root directory of a uv project, or specify the correct path with the --path option.
```

## トラブルシューティング

### uv.lock ファイルが見つからない
`uv.lock` ファイルを含むディレクトリでコマンドを実行しているか確認するか、`--path` オプションで正しいプロジェクトディレクトリを指定してください。

### ライセンス情報の取得に失敗する
一部のパッケージでは PyPI からのライセンス情報取得に失敗する場合があります。ツールの動作は以下の通りです。
1. 自動的に最大3回リトライ
2. 他のパッケージの処理を継続
3. 失敗したパッケージについて警告を表示
4. ライセンス情報なしでパッケージを出力に含める

### ネットワークの問題
プロキシやファイアウォールの背後にいる場合、`https://pypi.org` にアクセスできることを確認してください。ツールは API リクエストに 10 秒のタイムアウトを使用します。ファイアウォールとプロキシの設定については [ネットワーク要件](network.md) を参照してください。
