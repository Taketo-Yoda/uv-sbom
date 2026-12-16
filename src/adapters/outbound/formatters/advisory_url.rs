/// Returns the public web page of an advisory, chosen by its ID prefix.
///
/// - `CVE-*` → NVD (NIST)
/// - `GHSA-*` → GitHub Advisories
/// - All others (PYSEC, MAL, RUSTSEC, etc.) → OSV.dev
///
/// The ID comes from an external service, so it is percent-encoded; this
/// leaves well-formed advisory IDs unchanged.
pub(super) fn advisory_url(id: &str) -> String {
    let encoded = urlencoding::encode(id);
    if id.starts_with("CVE-") {
        format!("https://nvd.nist.gov/vuln/detail/{encoded}")
    } else if id.starts_with("GHSA-") {
        format!("https://github.com/advisories/{encoded}")
    } else {
        format!("https://osv.dev/vulnerability/{encoded}")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_advisory_url_known_prefixes_map_to_their_site() {
        for (id, expected) in [
            (
                "CVE-2024-1234",
                "https://nvd.nist.gov/vuln/detail/CVE-2024-1234",
            ),
            (
                "GHSA-abcd-1234-efgh",
                "https://github.com/advisories/GHSA-abcd-1234-efgh",
            ),
            (
                "PYSEC-2021-108",
                "https://osv.dev/vulnerability/PYSEC-2021-108",
            ),
            (
                "MAL-2024-1234",
                "https://osv.dev/vulnerability/MAL-2024-1234",
            ),
        ] {
            assert_eq!(advisory_url(id), expected);
        }
    }

    #[test]
    fn test_advisory_url_malformed_id_is_percent_encoded() {
        assert_eq!(
            advisory_url("X/../y) z"),
            "https://osv.dev/vulnerability/X%2F..%2Fy%29%20z"
        );
    }
}
