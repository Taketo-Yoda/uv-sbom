# Vendored CycloneDX 1.7 JSON schemas

`bom-1.7.schema.json` is an unmodified copy of the official CycloneDX 1.7 JSON
schema. It references three further schemas by relative `$ref`, so those are
vendored alongside it: `spdx.schema.json`, `jsf-0.82.schema.json`, and
`cryptography-defs.schema.json`. The CycloneDX formatter tests
(`src/adapters/outbound/formatters/cyclonedx_formatter/mod.rs`) validate
generated output against them, so CI needs no network access (#1420).

| Field | Value |
|-------|-------|
| Source URL | <https://raw.githubusercontent.com/CycloneDX/specification/master/schema/bom-1.7.schema.json> |
| Upstream commit | `CycloneDX/specification@52dc6af1178c975df9b4e880ed34fee682daa7de` (2026-12-10) |
| Schema `$id` | `http://cyclonedx.org/schema/bom-1.7.schema.json` |
| CycloneDX version | 1.7 |
| JSON Schema dialect | draft-07 |
| Retrieved | 2026-12-27 |
| `bom-1.7.schema.json` SHA-256 | `73308edec3ab2d38bfffd993e96a042b594314143b6971a6e9ed98bbb6bd76ce` (315,722 bytes) |
| `spdx.schema.json` SHA-256 | `4b345e2329f209f34e960ae2a8e7cb46a166907e6a45e94978565925dc47b359` (63,418 bytes) |
| `jsf-0.82.schema.json` SHA-256 | `8bae002c25e723db7ee1f26afde680ae1a2b1a8f6b4b4b0fd65dc3becb090aae` (8,058 bytes) |
| `cryptography-defs.schema.json` SHA-256 | `0f551d632ed351ffdadfec6f3f4c0583d80f5d21fe9e7abeea310578f0fd3eb5` (17,959 bytes) |

The schemas are published under the Apache License 2.0 (see the `$comment`
field in `bom-1.7.schema.json`). Do not edit them by hand. To update them,
download the files again from the source directory, then update the commit,
date, and SHA-256 values above.
