# suggest-fix-project

`uv-sbom` の `--suggest-fix` フラグを示すためのサンプルプロジェクトです。

## 目的

このプロジェクトには**意図的に古い直接依存関係**が含まれており、ロックされたバージョンが**脆弱な間接依存パッケージ**を引き起こします。以下の挙動を示すよう設計されています。

- 直接依存関係（`httpx`）のアップグレードで間接依存の脆弱性が**解消できる**
  → `--suggest-fix` の出力に **Upgradable（アップグレード可能）** 推奨が表示される
- 別の直接依存関係（`requests`）のアップグレードでは間接依存の脆弱性が**解消できない**
  → 出力に **Unresolvable（解消不可）** の警告が表示される

どちらも、内部で `uv lock --upgrade-package` を実行した実際の結果です。

> ⚠️ **これらのパッケージバージョンを本番環境で使用しないでください。** デモ目的で意図的に脆弱なバージョンを使用しています。

## 依存関係の構成

| 直接依存関係 | ロックバージョン | 間接依存 | 間接依存のバージョン | CVE |
|-------------|----------------|--------------|----------------|-----|
| `httpx` | 0.24.1 | `h11`（`httpcore` 経由） | 0.14.0 | [GHSA-vqfr-h8mv-ghfj](https://github.com/advisories/GHSA-vqfr-h8mv-ghfj) CRITICAL |
| `requests` | 2.31.0 | `urllib3` | 2.0.4 | 複数の HIGH/MEDIUM CVE |

### `httpx` のアップグレードで `h11` が修正される理由（Upgradable）

```
httpx 0.24.1  →  httpcore <0.18.0  →  h11 0.14.x   (CRITICAL CVE)
httpx 0.28.1  →  httpcore ==1.*    →  h11 >=0.16.0  (修正済み)
```

`uv lock --upgrade-package httpx` を実行すると、httpx が 0.28.1 にアップグレードされ、`httpcore==1.*` が要求されます。`httpcore 1.0.9+` はさらに `h11>=0.16` を要求するため、uv は h11 を 0.16.0（修正済みバージョン）に解決します。

### `requests` のアップグレードで `urllib3` が修正されない理由（Unresolvable）

```
requests 2.31.0  →  urllib3 >=1.21.1,<1.27  (ロック済み: 2.0.4*)
requests 2.32.5  →  urllib3 >=1.21.1,<3     (2.0.4 のままでも許容される)
```

`uv lock --upgrade-package requests` を実行すると requests は 2.32.5 にアップグレードされますが、urllib3 の制約が緩い（`<3`）ため、uv は urllib3 を 2.0.4 のまま維持します。urllib3 2.x の CVE を解決するには urllib3 を直接アップグレードする必要があり、`requests` のアップグレードだけでは対応できません。

> *注: ロックは urllib3 2.0.4 に解決されました。これは、ロックファイル作成時点（2023-09-01 カットオフ）で最新バージョンだったためです。

## 前提条件

- `uv-sbom` がソースからビルド済み（`cargo build --release`）またはインストール済み
- `uv` CLI が PATH に存在すること（`--suggest-fix` に必要）

## 使用方法

### ステップ 1: 基本的な CVE チェック（アップグレード提案なし）

```bash
# リポジトリルートから実行
uv-sbom -p examples/suggest-fix-project -f markdown
```

**表示される内容**
- `h11`、`urllib3`、`requests` の CVE を一覧表示する Vulnerability Report テーブル
- どの直接依存関係が各間接依存の CVE を引き起こしているかを示す Vulnerability Resolution Guide
- **「Recommended Action」列は表示されない**（`--suggest-fix` 未使用）

### ステップ 2: アップグレードアドバイザー（`--suggest-fix`）の使用

```bash
uv-sbom -p examples/suggest-fix-project --suggest-fix -f markdown
```

**出力抜粋（Vulnerability Resolution Guide）**

```markdown
## Vulnerability Resolution Guide

The following transitive dependencies have known vulnerabilities. The table shows which direct dependency introduces each vulnerable package.

| Vulnerable Package | Current | Fixed Version | Severity | Introduced By (Direct Dep) | Recommended Action | Vulnerability ID |
|--------------------|---------|---------------|----------|----------------------------|--------------------|------------------|
| h11 | 0.14.0 | 0.16.0 | 🔴 CRITICAL | httpx (0.24.1) | ⬆️ Upgrade httpx → 0.29.0 (resolves h11 to 0.16.0) | [GHSA-vqfr-h8mv-ghfj](https://github.com/advisories/GHSA-vqfr-h8mv-ghfj) |
| idna | 3.4 | 3.7 | 🟡 MEDIUM | httpx (0.24.1), requests (2.31.0) | ⚠️ Cannot resolve: upgrading httpx still resolves idna to 3.4 which does not satisfy >= 3.7 💡 Workaround: add `"idna>=3.7"` to `[tool.uv].constraint-dependencies` (✅ verified: resolves to 3.21) | [GHSA-jjg7-2v4v-x38h](https://github.com/advisories/GHSA-jjg7-2v4v-x38h) |
| urllib3 | 2.0.4 | 2.6.0 | 🟠 HIGH | requests (2.31.0) | ⚠️ Cannot resolve: upgrading requests still resolves urllib3 to 2.0.4 which does not satisfy >= 2.6.0 💡 Workaround: add `"urllib3>=2.6.0"` to `[tool.uv].constraint-dependencies` (✅ verified: resolves to 2.8.0) | [GHSA-2xpw-w6gg-jr37](https://github.com/advisories/GHSA-2xpw-w6gg-jr37) |
```

_（1回の実行で得られた全34件中3件の抜粋。解決されるバージョンは新しいパッケージバージョンの公開に伴い変動する場合があります。）_

「解決不可」のケースでは、`--suggest-fix` はパッケージを
[`[tool.uv].constraint-dependencies`](https://docs.astral.sh/uv/concepts/dependencies/#constraint-dependencies)
への追加も提案し、その制約で脆弱性が解決するかを検証します。
詳細は [docs/ja/dependency-insight.md](../../docs/ja/dependency-insight.md#制約依存関係によるワークアラウンド) を参照してください。

### ステップ 3: CycloneDX 形式でアップグレード情報を出力

```bash
uv-sbom -p examples/suggest-fix-project --suggest-fix -f cyclonedx
```

**表示される内容**
- 追加の `properties` を含む脆弱性エントリ
  - `uv-sbom:recommended-action`: 人間が読める推奨アクション
  - `uv-sbom:resolved-version`: シミュレートされたアップグレード後の間接依存のバージョン

### ステップ 4: 悪用可能性の優先順位付け（`--check-exploitability`）

```bash
uv-sbom -p examples/suggest-fix-project --check-exploitability -f markdown
```

**表示される内容**
- Vulnerability Report テーブルと Resolution Guide に「Exploited (KEV)」と「EPSS」の列が追加
- CISA KEV カタログに含まれる CVE は Exploited 列に「Yes」と表示
- EPSS パーセンタイルが序数文字列で表示（例: "87th percentile"）
- 脆弱性が EPSS パーセンタイル順（高い順）にソートされ、修正の優先順位付けに役立つ

**出力抜粋（Vulnerability Resolution Guide）**

```markdown
| Vulnerable Package | Current | Fixed Version | Severity | Introduced By (Direct Dep) | Vulnerability ID | Exploited (KEV) | EPSS |
|--------------------|---------|---------------|----------|----------------------------|------------------|-----------------|------|
| urllib3 | 2.0.4 | 2.6.3 | 🟠 HIGH | requests (2.31.0) | GHSA-38jv-5279-wg99 | No | 87th percentile |
| certifi | 2023.7.22 | 2024.7.4 | 🟢 LOW | httpx (0.24.1), requests (2.31.0) | GHSA-248v-346w-9cwc | No | 63rd percentile |
| h11 | 0.14.0 | 0.16.0 | 🔴 CRITICAL | httpx (0.24.1) | GHSA-vqfr-h8mv-ghfj | No | 46th percentile |
| anyio | 4.0.0 | 4.14.2 | 🔴 CRITICAL | httpx (0.24.1) | GHSA-82r6-8w77-94w6 | No | 19th percentile |
```

_（全32件中、EPSS パーセンタイル順の抜粋。EPSS 値はライブデータのため変動する可能性があります。）_

### ステップ 5: 深刻度でフィルタリング

```bash
# HIGH および CRITICAL の脆弱性のみ表示
uv-sbom -p examples/suggest-fix-project --suggest-fix \
  --severity-threshold high -f markdown
```

### ステップ 6: 依存関係ツリーの可視化（`--show-dependency-tree`）

このプロジェクトの `httpx` → `httpcore` → `anyio` → `idna`/`sniffio` という依存チェーンは3階層の深さがあり、
同梱サンプルの中で縮小した深さでの省略表示（truncation）を実際に再現できる唯一のプロジェクトです。
以下2コマンドの実際の出力全体は、[メイン README](../../README-JP.md) の「依存関係ツリーの可視化」の節を参照してください。

```bash
# ツリー全体（デフォルトの深さ3、省略なし）
uv-sbom -p examples/suggest-fix-project --show-dependency-tree --no-check-cve -f markdown --lang ja

# 深さ2で省略（anyio の子ノードが省略される）
uv-sbom -p examples/suggest-fix-project --show-dependency-tree --dependency-tree-depth 2 --no-check-cve -f markdown --lang ja
```

**表示される内容**
- 直接依存パッケージ（`httpx`、`requests`）ごとに1つのルートを持つ `## 依存関係ツリー` セクション
- 深さ2の場合、`anyio` の子ノードが `... (省略)` マーカーに置き換えられ、適用された深さを明記した注記が続く

### ステップ 7: インシデント対応（`--incident`）

ロックされている `urllib3` 2.0.4 は GHSA-v845-jxx5-vc9f（CVE-2023-43804）の影響を受けます。このアドバイザリには
`requests` が許容する範囲内にバックポートされた修正バージョン（2.0.6）があるため、「検証済みのアップグレードコマンド」が出るケースを確認できます。
実際の出力全体は、[メイン README](../../README-JP.md) の「インシデント対応」の節を参照してください。

```bash
# 影響あり・修正バージョンリリース済み・検証済みコマンド → 終了コード 1
uv-sbom -p examples/suggest-fix-project --incident GHSA-v845-jxx5-vc9f --lang ja

# 影響なし（requests は修正済みの 2.31.0 にロック）。CVE ID は GHSA レコードへ解決される → 終了コード 0
uv-sbom -p examples/suggest-fix-project --incident CVE-2023-32681 --lang ja

# 同じ確認を手動指定の範囲で行う（OSV 未登録のアドバイザリ向け。引用符が必要）→ 終了コード 1
uv-sbom -p examples/suggest-fix-project --incident "urllib3<2.0.6" --lang ja
```

**表示される内容**
- `### 1. 影響` に、`requests → urllib3` 経由の間接依存として `urllib3` 2.0.4
- `### 2. パッチ状況` に `2.0.6 で修正 — リリース済み`
- `### 3. 次のアクション` に、試行解決で検証済みの `uv lock --upgrade-package urllib3==2.0.6` + `uv sync` ブロック
- 手動指定の範囲では、見出しが `` ## インシデントレポート（手動指定の範囲）: `urllib3<2.0.6` `` になり、その後に、範囲がユーザー指定であり脆弱性データベースで検証されていない旨の注意書きが続く

## 出力例

```markdown
## Vulnerability Resolution Guide

The following transitive dependencies have known vulnerabilities. The table shows which direct dependency introduces each vulnerable package.

| Vulnerable Package | Current | Fixed Version | Severity | Introduced By (Direct Dep) | Recommended Action | Vulnerability ID |
|--------------------|---------|---------------|----------|----------------------------|--------------------|------------------|
| h11 | 0.14.0 | 0.16.0 | 🔴 CRITICAL | httpx (0.24.1) | ⬆️ Upgrade httpx → 0.29.0 (resolves h11 to 0.16.0) | [GHSA-vqfr-h8mv-ghfj](https://github.com/advisories/GHSA-vqfr-h8mv-ghfj) |
| urllib3 | 2.0.4 | 2.6.0 | 🟠 HIGH | requests (2.31.0) | ⚠️ Cannot resolve: upgrading requests still resolves urllib3 to 2.0.4 which does not satisfy >= 2.6.0 💡 Workaround: add `"urllib3>=2.6.0"` to `[tool.uv].constraint-dependencies` (✅ verified: resolves to 2.8.0) | [GHSA-2xpw-w6gg-jr37](https://github.com/advisories/GHSA-2xpw-w6gg-jr37) |
```

_（解決されるバージョンは新しいパッケージバージョンの公開に伴い変動する場合があります。）_

## 他のサンプルとの比較

| | `examples/sample-project` | `examples/suggest-fix-project` | `examples/abandoned-packages-project` |
|---|---|---|---|
| 脆弱なパッケージ | すべて**直接**依存関係 | すべて**間接**依存 | なし（放置パッケージチェックに特化） |
| Resolution Guide | 非表示（間接依存の CVE なし） | Recommended Action 付きで表示 | 非表示 |
| `--suggest-fix` の出力 | アップグレード提案なし | Upgradable + Unresolvable のケース | 対象外 |
| `--check-abandoned` デモ | 一部 | ❌ 対象外 | ✅ あり（4パッケージ、常にフラグ） |

基本的な CVE チェックや `--check-license` 機能を試す場合は `sample-project` を使用してください。
`--suggest-fix` アップグレードアドバイザー機能を試す場合はこのプロジェクトを使用してください。
`--check-abandoned` 機能を確実な出力で試す場合は `abandoned-packages-project` を使用してください。
