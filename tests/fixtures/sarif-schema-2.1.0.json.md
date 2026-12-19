# Vendored SARIF 2.1.0 JSON schema

`sarif-schema-2.1.0.json` is an unmodified copy of the official SARIF 2.1.0 JSON
schema. The SARIF formatter tests (`src/adapters/outbound/formatters/sarif_formatter/mod.rs`)
validate generated output against it, so CI needs no network access (#1339).

| Field | Value |
|-------|-------|
| Source URL | <https://raw.githubusercontent.com/oasis-tcs/sarif-spec/main/sarif-2.1/schema/sarif-schema-2.1.0.json> |
| Upstream commit | `oasis-tcs/sarif-spec@a560296ca8c921f3bdb8d4a8db57ab83dae968a7` (2024-05-02) |
| Schema `id` | `https://docs.oasis-open.org/sarif/sarif/v2.1.0/errata01/os/schemas/sarif-schema-2.1.0.json` |
| SARIF version | 2.1.0 (OASIS Standard, Errata 01) |
| JSON Schema dialect | draft-04 |
| Retrieved | 2026-12-19 |
| SHA-256 | `c3b4bb2d6093897483348925aaa73af03b3e3f4bd4ca38cef26dcb4212a2682e` (112,768 bytes) |

Do not edit the schema by hand. To update it, download the file again from the
source URL, then update the commit, date, and SHA-256 above.
