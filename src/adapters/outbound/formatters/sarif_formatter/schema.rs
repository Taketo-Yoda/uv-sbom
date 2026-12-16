use serde::{Serialize, Serializer};

/// The scanned file, relative to the repository root. An absolute path would
/// expose the machine's layout and differ between machines.
const LOCKFILE_URI: &str = "uv.lock";

/// Root object of a SARIF 2.1.0 file.
#[derive(Debug, Serialize)]
pub(super) struct SarifLog {
    #[serde(rename = "$schema")]
    pub(super) schema: &'static str,
    pub(super) version: &'static str,
    pub(super) runs: Vec<Run>,
}

/// One invocation of the tool. `results` is always written, because SARIF
/// reads an empty array as "scanned, nothing found".
#[derive(Debug, Serialize)]
pub(super) struct Run {
    pub(super) tool: Tool,
    pub(super) artifacts: Vec<Artifact>,
    pub(super) results: Vec<SarifResult>,
}

#[derive(Debug, Serialize)]
pub(super) struct Tool {
    pub(super) driver: Driver,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub(super) struct Driver {
    pub(super) name: String,
    pub(super) version: String,
    pub(super) information_uri: &'static str,
    pub(super) rules: Vec<Rule>,
}

/// Definition of a rule (SARIF `reportingDescriptor`), shared by every result
/// that refers to it.
#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub(super) struct Rule {
    pub(super) id: String,
    pub(super) short_description: Text,
    pub(super) full_description: Text,
    pub(super) help: Text,
    pub(super) help_uri: String,
    pub(super) default_configuration: Configuration,
    pub(super) properties: RuleProperties,
}

/// A SARIF `message` / `multiformatMessageString` with plain text only.
#[derive(Debug, Serialize)]
pub(super) struct Text {
    pub(super) text: String,
}

impl Text {
    pub(super) fn new(text: impl Into<String>) -> Self {
        Self { text: text.into() }
    }
}

#[derive(Debug, Serialize)]
pub(super) struct Configuration {
    pub(super) level: Level,
}

/// SARIF result level, ordered from least to most serious.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "lowercase")]
pub(super) enum Level {
    Note,
    Warning,
    Error,
}

/// Rule properties read by GitHub Code Scanning.
#[derive(Debug, Serialize)]
pub(super) struct RuleProperties {
    pub(super) tags: Vec<&'static str>,
    #[serde(rename = "security-severity", skip_serializing_if = "Option::is_none")]
    pub(super) security_severity: Option<SecuritySeverity>,
}

/// CVSS score, written as a string with one decimal place (`"9.8"`) because
/// GitHub Code Scanning requires a string.
#[derive(Debug, Clone, Copy, PartialEq, PartialOrd)]
pub(super) struct SecuritySeverity(pub(super) f32);

impl Serialize for SecuritySeverity {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.collect_str(&format_args!("{:.1}", self.0))
    }
}

/// A single finding.
#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub(super) struct SarifResult {
    pub(super) rule_id: String,
    pub(super) rule_index: usize,
    pub(super) level: Level,
    pub(super) message: Text,
    pub(super) locations: Vec<Location>,
    pub(super) partial_fingerprints: PartialFingerprints,
    pub(super) properties: ResultProperties,
}

/// Identity of a finding across runs.
///
/// The key name suggests a line hash, but it is the only key GitHub Code
/// Scanning uses to match alerts, so the logical fingerprint is stored there.
#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub(super) struct PartialFingerprints {
    pub(super) primary_location_line_hash: String,
}

/// Additional data about a vulnerability finding. The exploitability fields
/// are present only when `--check-exploitability` supplied them.
#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub(super) struct ResultProperties {
    pub(super) tags: Vec<&'static str>,
    #[serde(rename = "security-severity", skip_serializing_if = "Option::is_none")]
    pub(super) security_severity: Option<SecuritySeverity>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(super) in_kev: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(super) epss_percentile: Option<f32>,
}

/// A location without a line number: `uv.lock` is generated, and its line
/// numbers shift with every dependency change.
#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub(super) struct Location {
    pub(super) physical_location: PhysicalLocation,
}

impl Location {
    /// The `uv.lock` file as a whole.
    pub(super) fn lockfile() -> Self {
        Self {
            physical_location: PhysicalLocation {
                artifact_location: ArtifactLocation { uri: LOCKFILE_URI },
            },
        }
    }
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub(super) struct PhysicalLocation {
    pub(super) artifact_location: ArtifactLocation,
}

#[derive(Debug, Serialize)]
pub(super) struct ArtifactLocation {
    pub(super) uri: &'static str,
}

/// A file covered by the scan.
#[derive(Debug, Serialize)]
pub(super) struct Artifact {
    pub(super) location: ArtifactLocation,
}

impl Artifact {
    /// The scanned `uv.lock`.
    pub(super) fn lockfile() -> Self {
        Self {
            location: ArtifactLocation { uri: LOCKFILE_URI },
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_security_severity_serializes_as_one_decimal_string() {
        for (score, expected) in [(9.8, "\"9.8\""), (10.0, "\"10.0\""), (0.0, "\"0.0\"")] {
            let json = serde_json::to_string(&SecuritySeverity(score)).unwrap();
            assert_eq!(json, expected);
        }
    }

    #[test]
    fn test_level_serializes_lowercase_and_orders_by_seriousness() {
        assert_eq!(serde_json::to_string(&Level::Error).unwrap(), "\"error\"");
        assert!(Level::Note < Level::Warning && Level::Warning < Level::Error);
    }

    #[test]
    fn test_location_is_relative_lockfile_without_region() {
        assert_eq!(
            serde_json::to_string(&Location::lockfile()).unwrap(),
            r#"{"physicalLocation":{"artifactLocation":{"uri":"uv.lock"}}}"#
        );
    }
}
