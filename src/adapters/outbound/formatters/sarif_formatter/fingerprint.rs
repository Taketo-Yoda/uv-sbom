use sha2::{Digest, Sha256};

/// Separates the fingerprint parts; it cannot occur in an advisory ID, a
/// package name, or a version, so different parts never join to the same input.
const SEPARATOR: &str = "\0";

/// Returns the stable identity of a finding as a lowercase hex SHA-256 digest.
///
/// Code scanning platforms use it to recognize the same finding across runs,
/// so it must depend only on what the finding is about, never on its position
/// in `uv.lock`. For a vulnerability, `rule_id` is the advisory ID.
///
/// Changing the input or its format makes every existing alert look new.
pub(super) fn fingerprint(rule_id: &str, package_name: &str, package_version: &str) -> String {
    let input = [rule_id, package_name, package_version].join(SEPARATOR);
    Sha256::digest(input.as_bytes())
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_fingerprint_known_input_matches_pinned_digest() {
        // printf 'CVE-2024-1234\0requests\0002.31.0' | sha256sum
        assert_eq!(
            fingerprint("CVE-2024-1234", "requests", "2.31.0"),
            "b4ac1208fc519e29579a4c97dc69c8d4f63d680c0d9bbd6d8020265651ac7ae0"
        );
    }

    #[test]
    fn test_fingerprint_any_part_changed_differs() {
        let base = fingerprint("CVE-2024-1234", "requests", "2.31.0");
        assert_ne!(base, fingerprint("CVE-2024-9999", "requests", "2.31.0"));
        assert_ne!(base, fingerprint("CVE-2024-1234", "urllib3", "2.31.0"));
        assert_ne!(base, fingerprint("CVE-2024-1234", "requests", "2.32.0"));
    }

    #[test]
    fn test_fingerprint_shifted_part_boundary_differs() {
        assert_ne!(fingerprint("R", "ab", "1"), fingerprint("R", "a", "b1"));
    }
}
