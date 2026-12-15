mod advisory_mapping;
mod cvss;
mod dto;

use self::cvss::{parse_cvss_score, parse_severity_string};
use crate::i18n::{Locale, Messages};
use crate::ports::outbound::{AdvisoryRepository, ProgressCallback, VulnerabilityRepository};
use crate::sbom_generation::domain::advisory::Advisory;
use crate::sbom_generation::domain::services::advisory_range_matcher::AdvisoryRangeMatcher;
use crate::sbom_generation::domain::vulnerability::{
    CvssScore, PackageVulnerabilities, Severity, Vulnerability,
};
use crate::sbom_generation::domain::Package;
use crate::shared::response_size_guard;
use crate::shared::Result;
use async_trait::async_trait;
use dto::{OsvBatchQuery, OsvBatchResponse, OsvPackage, OsvQuery, OsvResult, OsvVulnerability};
use reqwest::{Client, StatusCode};
use std::time::Duration;

/// OSV API client for fetching vulnerability data
///
/// Uses the OSV.dev Batch Query API to efficiently check multiple packages.
/// Implements async operations for parallel vulnerability fetching.
///
/// # Security
/// - Implements rate limiting (10 req/sec) using tokio::time::sleep
/// - Implements timeout (30 seconds)
/// - Does not retry failed requests (fail fast for CVE checks)
/// - Never drops a vulnerability reported by the batch query: if its details
///   cannot be obtained, it is returned without them (#1278)
#[derive(Clone)]
pub struct OsvClient {
    client: Client,
    base_url: String,
    /// Locale for localizing the per-vulnerability detail-fetch failure warning
    /// (see `fetch_vulnerabilities_with_progress`). Held directly on the adapter
    /// rather than threaded through an application-layer error-return channel,
    /// matching the precedent in `FileSystemWriter`
    /// (`src/adapters/outbound/filesystem/file_writer.rs`), which also holds a
    /// `Locale` and formats/prints a localized message itself.
    locale: Locale,
    max_response_bytes: usize,
}

impl OsvClient {
    const API_BASE_URL: &'static str = "https://api.osv.dev";
    const TIMEOUT_SECONDS: u64 = 30;
    const RATE_LIMIT_MS: u64 = 100; // 10 req/sec
    const MAX_BATCH_SIZE: usize = 100; // OSV API limit
    const MAX_RESPONSE_BYTES: usize = 10 * 1024 * 1024; // 10 MB — well above any realistic OSV API response

    /// Creates a new OSV API client with default configuration
    pub fn new(locale: Locale) -> Result<Self> {
        Self::build(Self::API_BASE_URL.to_string(), locale)
    }

    /// Creates a client pointed at a custom base URL (e.g. a wiremock server),
    /// for tests only.
    #[cfg(test)]
    fn new_with_base_url(base_url: impl Into<String>, locale: Locale) -> Result<Self> {
        Self::build(base_url.into(), locale)
    }

    /// Overrides the response-size limit, so tests can exercise the boundary
    /// without serving multi-megabyte bodies.
    #[cfg(test)]
    fn with_max_response_bytes(mut self, max_response_bytes: usize) -> Self {
        self.max_response_bytes = max_response_bytes;
        self
    }

    /// Shared constructor logic for [`Self::new`] and [`Self::new_with_base_url`].
    fn build(base_url: String, locale: Locale) -> Result<Self> {
        let version = env!("CARGO_PKG_VERSION");
        let user_agent = format!("uv-sbom/{}", version);
        let client = Client::builder()
            .timeout(Duration::from_secs(Self::TIMEOUT_SECONDS))
            .user_agent(user_agent)
            .build()?;

        Ok(Self {
            client,
            base_url,
            locale,
            max_response_bytes: Self::MAX_RESPONSE_BYTES,
        })
    }

    /// Fetches vulnerabilities for a batch of packages (async)
    async fn fetch_batch(&self, packages: &[Package]) -> Result<Vec<OsvResult>> {
        // Build batch query
        let queries: Vec<OsvQuery> = packages
            .iter()
            .map(|pkg| OsvQuery {
                package: OsvPackage {
                    name: pkg.name().to_string(),
                    ecosystem: "PyPI".to_string(),
                },
                version: pkg.version().to_string(),
            })
            .collect();

        let batch_query = OsvBatchQuery { queries };

        // Send async request
        let url = format!("{}/v1/querybatch", self.base_url);
        let response = self.client.post(&url).json(&batch_query).send().await?;

        if !response.status().is_success() {
            anyhow::bail!("OSV API returned status code {}", response.status());
        }

        let bytes = response_size_guard::read_bounded_bytes(
            response,
            self.max_response_bytes,
            Some("OSV batch query"),
        )
        .await?;
        let batch_response: OsvBatchResponse = serde_json::from_slice(&bytes)?;
        Ok(batch_response.results)
    }

    /// Fetches detailed vulnerability information by ID (async)
    ///
    /// The batch API returns minimal information. To get severity and other details,
    /// we need to query each vulnerability individually.
    async fn fetch_vulnerability_details(&self, vuln_id: &str) -> Result<OsvVulnerability> {
        self.fetch_vulnerability_details_opt(vuln_id)
            .await?
            .ok_or_else(|| {
                anyhow::anyhow!(
                    "OSV API returned status code {} for vulnerability {}",
                    StatusCode::NOT_FOUND,
                    vuln_id
                )
            })
    }

    /// Same as [`Self::fetch_vulnerability_details`], but maps HTTP 404 to
    /// `Ok(None)` so the advisory path can distinguish "no such advisory" from
    /// a failure. Shared by both paths so they cannot drift apart.
    async fn fetch_vulnerability_details_opt(
        &self,
        vuln_id: &str,
    ) -> Result<Option<OsvVulnerability>> {
        let url = format!("{}/v1/vulns/{}", self.base_url, vuln_id);
        let response = self.client.get(&url).send().await?;

        if response.status() == StatusCode::NOT_FOUND {
            return Ok(None);
        }
        if !response.status().is_success() {
            anyhow::bail!(
                "OSV API returned status code {} for vulnerability {}",
                response.status(),
                vuln_id
            );
        }

        let bytes = response_size_guard::read_bounded_bytes(
            response,
            self.max_response_bytes,
            Some(&format!("OSV vulnerability {}", vuln_id)),
        )
        .await?;
        let vuln: OsvVulnerability = serde_json::from_slice(&bytes)?;
        Ok(Some(vuln))
    }

    /// Derives the CVSS score and severity of an OSV record.
    ///
    /// Shared by the batch path ([`Self::convert_to_vulnerability`]) and the
    /// advisory path ([`Self::to_advisory`]) so the two cannot diverge.
    fn compute_severity(osv_vuln: &OsvVulnerability) -> (Option<CvssScore>, Severity) {
        // Extract CVSS score - first parseable V3 entry wins, then V4
        // (an unparseable V3 entry falls through to V4 rather than to
        // database_specific.severity)
        let cvss_score = osv_vuln.severity.as_ref().and_then(|severities| {
            let first_scored = |severity_type: &str| {
                severities
                    .iter()
                    .filter(|s| s.severity_type == severity_type)
                    .find_map(|s| parse_cvss_score(&s.score))
            };
            first_scored("CVSS_V3").or_else(|| first_scored("CVSS_V4"))
        });

        // Determine severity with fallback strategy:
        // 1. First: use CVSS score if available
        // 2. Second: fallback to database_specific.severity string
        // 3. Third: default to Severity::None
        let severity = if let Some(score) = cvss_score {
            Severity::from_cvss_score(score)
        } else if let Some(db_severity) = osv_vuln
            .database_specific
            .as_ref()
            .and_then(|db| db.severity.as_deref())
        {
            parse_severity_string(db_severity)
        } else {
            Severity::None
        };

        (cvss_score, severity)
    }

    /// Converts a single OSV vulnerability to domain model
    ///
    /// The fixed version is selected for the locked `package` with the same
    /// rule as `--incident` mode (`AdvisoryRangeMatcher`): only PyPI
    /// `ECOSYSTEM` ranges that contain the locked version are considered, and
    /// the smallest `fixed` above it wins. GIT commit SHAs and other release
    /// lines' backport fixes are therefore never reported (#1218). When no
    /// such range carries a fix, the fixed version is `None`; the
    /// vulnerability itself is still reported, since OSV's batch query
    /// already decided it applies.
    fn convert_to_vulnerability(
        &self,
        osv_vuln: &OsvVulnerability,
        package: &Package,
    ) -> Result<Vulnerability> {
        let (cvss_score, severity) = Self::compute_severity(osv_vuln);

        let fixed_version = AdvisoryRangeMatcher::match_package(
            &Self::to_advisory(osv_vuln),
            package.name(),
            package.version(),
        )
        .and_then(|matched| matched.fixed_version);

        Vulnerability::new(
            osv_vuln.id.clone(),
            cvss_score,
            severity,
            fixed_version,
            osv_vuln.summary.clone(),
            osv_vuln.aliases.clone(),
        )
    }

    /// Maps an OSV record to the domain `Advisory`.
    ///
    /// Shared by `--incident` mode ([`AdvisoryRepository::fetch_advisory`])
    /// and the batch CVE path ([`Self::convert_to_vulnerability`], #1218), so
    /// a change to the range filtering in [`advisory_mapping`] affects both.
    /// CVE-sourced records carry no `package` and only GIT ranges, so they
    /// map to an advisory with no affected packages but with their aliases
    /// intact.
    fn to_advisory(osv_vuln: &OsvVulnerability) -> Advisory {
        let severity = match Self::compute_severity(osv_vuln).1 {
            Severity::None => None,
            s => Some(s),
        };
        let affected = advisory_mapping::to_affected_packages(osv_vuln);

        Advisory {
            id: osv_vuln.id.clone(),
            aliases: osv_vuln.aliases.clone(),
            summary: osv_vuln.summary.clone(),
            severity,
            affected,
        }
    }
}

#[async_trait]
impl AdvisoryRepository for OsvClient {
    /// Does not retry, matching the batch path's fail-fast contract.
    async fn fetch_advisory(&self, advisory_id: &str) -> Result<Option<Advisory>> {
        // The ID is user input here (unlike the batch path, where IDs come
        // from OSV itself), so validate and encode it before building the URL.
        crate::shared::security::validate_url_component(advisory_id, "Advisory ID")?;
        let encoded = urlencoding::encode(advisory_id);
        Ok(self
            .fetch_vulnerability_details_opt(&encoded)
            .await?
            .map(|osv_vuln| Self::to_advisory(&osv_vuln)))
    }
}

#[async_trait]
impl VulnerabilityRepository for OsvClient {
    async fn fetch_vulnerabilities(
        &self,
        packages: Vec<Package>,
    ) -> Result<Vec<PackageVulnerabilities>> {
        // Call the version with progress but with a no-op callback
        self.fetch_vulnerabilities_with_progress(packages, Box::new(|_, _| {}))
            .await
    }

    async fn fetch_vulnerabilities_with_progress(
        &self,
        packages: Vec<Package>,
        progress_callback: ProgressCallback<'static>,
    ) -> Result<Vec<PackageVulnerabilities>> {
        // Step 1: Fetch batch results and count total vulnerabilities
        let mut batch_results: Vec<(Package, OsvResult)> = Vec::new();
        let mut total_vulns = 0;

        for chunk in packages.chunks(Self::MAX_BATCH_SIZE) {
            if !batch_results.is_empty() {
                tokio::time::sleep(Duration::from_millis(Self::RATE_LIMIT_MS)).await;
            }

            let osv_results = self.fetch_batch(chunk).await?;

            for (package, osv_result) in chunk.iter().zip(osv_results) {
                total_vulns += osv_result.vulns.len();
                batch_results.push((package.clone(), osv_result));
            }
        }

        // Step 2: Process vulnerabilities with progress reporting
        let mut all_results = Vec::new();
        let mut processed_vulns = 0;

        for (package, osv_result) in batch_results {
            if osv_result.vulns.is_empty() {
                continue;
            }

            let mut vulnerabilities: Vec<Vulnerability> = Vec::new();

            for osv_vuln in &osv_result.vulns {
                // Report progress before fetching
                processed_vulns += 1;
                progress_callback(processed_vulns, total_vulns);

                // Fetch detailed vulnerability information (async)
                let evaluated = self
                    .fetch_vulnerability_details(&osv_vuln.id)
                    .await
                    .and_then(|detailed| self.convert_to_vulnerability(&detailed, &package));
                match evaluated {
                    Ok(vuln) => vulnerabilities.push(vuln),
                    Err(e) => {
                        let msgs = Messages::for_locale(self.locale);
                        eprintln!(
                            "{}",
                            Messages::format(
                                msgs.warn_vuln_detail_fetch_failed,
                                &[&osv_vuln.id, &e.to_string()]
                            )
                        );
                        // The batch query already said it applies, so keep it
                        // under the batch ID instead of failing open.
                        vulnerabilities.push(Vulnerability::without_details(osv_vuln.id.clone())?);
                    }
                }

                // Rate limiting: small delay between detail requests (async)
                tokio::time::sleep(Duration::from_millis(Self::RATE_LIMIT_MS)).await;
            }

            all_results.push(PackageVulnerabilities::new(
                package.name().to_string(),
                package.version().to_string(),
                vulnerabilities,
            ));
        }

        Ok(all_results)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sbom_generation::domain::advisory::AffectedRange;
    use wiremock::matchers::{method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    /// Small limit for the response-size tests, so they never serve the
    /// production-sized (10 MiB) bodies that made them flaky (#1004).
    const TEST_LIMIT: usize = 1024;

    #[test]
    fn test_osv_client_creation() {
        let client = OsvClient::new(Locale::En);
        assert!(client.is_ok());
    }

    #[test]
    fn test_production_response_limit_is_10_mib() {
        let client = OsvClient::new(Locale::En).unwrap();
        // A literal, not `MAX_RESPONSE_BYTES`, so changing the const fails here.
        assert_eq!(client.max_response_bytes, 10 * 1024 * 1024);
    }

    // Integration test - requires network access
    // Uncomment to run with real OSV API
    // #[test]
    // fn test_fetch_vulnerabilities_real() {
    //     let client = OsvClient::new(Locale::En).unwrap();
    //     let packages = vec![
    //         Package::new("requests".to_string(), "2.3.0".to_string()).unwrap(),
    //     ];
    //     let result = client.fetch_vulnerabilities(packages);
    //     assert!(result.is_ok());
    // }

    fn test_package() -> Package {
        Package::new("requests".to_string(), "2.31.0".to_string()).unwrap()
    }

    /// Mounts a batch-query response reporting `vuln_ids` for the single
    /// queried package.
    async fn mount_batch(mock_server: &MockServer, vuln_ids: &[&str]) {
        let vulns: Vec<_> = vuln_ids
            .iter()
            .map(|id| serde_json::json!({ "id": id }))
            .collect();
        Mock::given(method("POST"))
            .and(path("/v1/querybatch"))
            .respond_with(
                ResponseTemplate::new(200)
                    .set_body_json(serde_json::json!({ "results": [ { "vulns": vulns } ] })),
            )
            .mount(mock_server)
            .await;
    }

    /// Runs a check where the batch query reports `vuln_id` and the detail
    /// request answers with `detail`, and returns the single finding.
    ///
    /// The localized warning text is covered by the `src/i18n/` tests, because
    /// capturing stderr in-process is unreliable.
    async fn fetch_single_finding(
        vuln_id: &str,
        detail: ResponseTemplate,
        locale: Locale,
    ) -> Vulnerability {
        let mock_server = MockServer::start().await;
        mount_batch(&mock_server, &[vuln_id]).await;
        Mock::given(method("GET"))
            .and(path(format!("/v1/vulns/{vuln_id}")))
            .respond_with(detail)
            .mount(&mock_server)
            .await;

        let client = OsvClient::new_with_base_url(mock_server.uri(), locale).unwrap();
        let result = client
            .fetch_vulnerabilities(vec![test_package()])
            .await
            .unwrap();

        assert_eq!(result.len(), 1);
        assert_eq!(result[0].package_name(), "requests");
        assert_eq!(result[0].vulnerabilities().len(), 1);
        result[0].vulnerabilities()[0].clone()
    }

    #[tokio::test]
    async fn test_fetch_vulnerabilities_detail_fetch_failure_is_kept_as_unevaluated() {
        // Regression test for #1278: these findings used to be dropped, so a
        // scan could exit 0 although the batch query had reported them.
        for detail in [
            ResponseTemplate::new(500),
            ResponseTemplate::new(404),
            ResponseTemplate::new(200).set_body_string("not json"),
        ] {
            for locale in [Locale::En, Locale::Ja] {
                let vuln = fetch_single_finding("CVE-2024-0001", detail.clone(), locale).await;
                assert_eq!(vuln.id(), "CVE-2024-0001");
                assert!(vuln.is_unevaluated());
            }
        }
    }

    #[tokio::test]
    async fn test_fetch_vulnerabilities_conversion_failure_is_kept_under_batch_id() {
        // An empty ID in the detail record makes the domain conversion fail.
        let detail = ResponseTemplate::new(200).set_body_json(serde_json::json!({ "id": "" }));
        let vuln = fetch_single_finding("CVE-2024-0001", detail, Locale::En).await;
        assert_eq!(vuln.id(), "CVE-2024-0001");
        assert!(vuln.is_unevaluated());
    }

    #[tokio::test]
    async fn test_fetch_vulnerabilities_malicious_detail_failure_is_kept() {
        let vuln =
            fetch_single_finding("MAL-2024-0001", ResponseTemplate::new(500), Locale::En).await;
        assert!(vuln.is_malicious());
        assert!(!vuln.is_unevaluated());
    }

    #[tokio::test]
    async fn test_fetch_vulnerabilities_one_detail_failure_keeps_both_findings() {
        let mock_server = MockServer::start().await;
        mount_batch(&mock_server, &["CVE-2024-0001", "CVE-2024-0002"]).await;
        Mock::given(method("GET"))
            .and(path("/v1/vulns/CVE-2024-0001"))
            .respond_with(ResponseTemplate::new(500))
            .mount(&mock_server)
            .await;
        Mock::given(method("GET"))
            .and(path("/v1/vulns/CVE-2024-0002"))
            .respond_with(
                ResponseTemplate::new(200)
                    .set_body_json(serde_json::json!({ "id": "CVE-2024-0002" })),
            )
            .mount(&mock_server)
            .await;

        let client = OsvClient::new_with_base_url(mock_server.uri(), Locale::En).unwrap();
        let result = client
            .fetch_vulnerabilities(vec![test_package()])
            .await
            .unwrap();

        let unevaluated: Vec<(&str, bool)> = result[0]
            .vulnerabilities()
            .iter()
            .map(|v| (v.id(), v.is_unevaluated()))
            .collect();
        assert_eq!(
            unevaluated,
            vec![("CVE-2024-0001", true), ("CVE-2024-0002", false)]
        );
    }

    #[tokio::test]
    async fn test_fetch_vulnerabilities_detail_fetch_success_happy_path() {
        // Happy-path coverage for the base_url plumbing introduced alongside
        // the #825 change: a broken URL template would fail this test even
        // though the failure-path tests above would still pass.
        let mock_server = MockServer::start().await;
        mount_batch(&mock_server, &["CVE-2024-0001"]).await;
        Mock::given(method("GET"))
            .and(path("/v1/vulns/CVE-2024-0001"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "id": "CVE-2024-0001",
                "summary": "Test vulnerability",
                "severity": [
                    {
                        "type": "CVSS_V3",
                        "score": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"
                    }
                ]
            })))
            .mount(&mock_server)
            .await;

        let client = OsvClient::new_with_base_url(mock_server.uri(), Locale::En).unwrap();
        let result = client
            .fetch_vulnerabilities(vec![test_package()])
            .await
            .unwrap();

        assert_eq!(result.len(), 1);
        assert_eq!(result[0].vulnerabilities().len(), 1);
        assert_eq!(result[0].vulnerabilities()[0].id(), "CVE-2024-0001");
    }

    /// Builds a syntactically valid OSV vulnerability-detail JSON body whose
    /// total length is exactly `total_len` bytes, padded via the `summary`
    /// field. The body is deliberately *valid* JSON: if the size guard were
    /// absent, deserialization would succeed, so an error from the client
    /// proves the guard fired rather than a parse failure.
    fn vuln_json_of_len(total_len: usize) -> Vec<u8> {
        let prefix: &[u8] = br#"{"id":"CVE-2024-0001","summary":""#;
        let suffix: &[u8] = br#""}"#;
        let mut body = Vec::with_capacity(total_len);
        body.extend_from_slice(prefix);
        body.resize(total_len - suffix.len(), b'x');
        body.extend_from_slice(suffix);
        assert_eq!(body.len(), total_len);
        body
    }

    /// Same, for the batch-query endpoint's response shape.
    fn batch_json_of_len(total_len: usize) -> Vec<u8> {
        let prefix: &[u8] = br#"{"results":[{"vulns":[{"id":"CVE-2024-0001","summary":""#;
        let suffix: &[u8] = br#""}]}]}"#;
        let mut body = Vec::with_capacity(total_len);
        body.extend_from_slice(prefix);
        body.resize(total_len - suffix.len(), b'x');
        body.extend_from_slice(suffix);
        assert_eq!(body.len(), total_len);
        body
    }

    #[tokio::test]
    async fn test_fetch_batch_rejects_oversized_response() {
        let mock_server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/v1/querybatch"))
            .respond_with(
                ResponseTemplate::new(200)
                    .set_body_raw(batch_json_of_len(TEST_LIMIT + 1), "application/json"),
            )
            .mount(&mock_server)
            .await;

        let client = OsvClient::new_with_base_url(mock_server.uri(), Locale::En)
            .unwrap()
            .with_max_response_bytes(TEST_LIMIT);
        let err = client.fetch_batch(&[test_package()]).await.unwrap_err();
        let msg = err.to_string();
        // "too large" is the Content-Length pre-check branch specifically.
        assert!(msg.contains("too large"), "unexpected error: {msg}");
        // Proves the "OSV batch query" context is actually threaded through
        // to the shared guard, not silently dropped at the call site.
        assert!(msg.contains("OSV batch query"), "unexpected error: {msg}");
    }

    #[tokio::test]
    async fn test_fetch_batch_accepts_response_at_limit() {
        // Exactly at the limit must pass: proves the comparison is `>`, not `>=`.
        let mock_server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/v1/querybatch"))
            .respond_with(
                ResponseTemplate::new(200)
                    .set_body_raw(batch_json_of_len(TEST_LIMIT), "application/json"),
            )
            .mount(&mock_server)
            .await;

        let client = OsvClient::new_with_base_url(mock_server.uri(), Locale::En)
            .unwrap()
            .with_max_response_bytes(TEST_LIMIT);
        let results = client.fetch_batch(&[test_package()]).await.unwrap();
        assert_eq!(results.len(), 1);
        assert_eq!(results[0].vulns.len(), 1);
    }

    #[tokio::test]
    async fn test_fetch_vulnerability_details_rejects_oversized_response() {
        let mock_server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/v1/vulns/CVE-2024-0001"))
            .respond_with(
                ResponseTemplate::new(200)
                    .set_body_raw(vuln_json_of_len(TEST_LIMIT + 1), "application/json"),
            )
            .mount(&mock_server)
            .await;

        let client = OsvClient::new_with_base_url(mock_server.uri(), Locale::En)
            .unwrap()
            .with_max_response_bytes(TEST_LIMIT);
        let err = client
            .fetch_vulnerability_details("CVE-2024-0001")
            .await
            .unwrap_err();
        let msg = err.to_string();
        assert!(msg.contains("too large"), "unexpected error: {msg}");
        // Proves the "OSV vulnerability {id}" context is actually threaded
        // through to the shared guard, not silently dropped at the call site.
        assert!(
            msg.contains("OSV vulnerability CVE-2024-0001"),
            "unexpected error: {msg}"
        );
    }

    #[tokio::test]
    async fn test_fetch_vulnerability_details_accepts_response_at_limit() {
        let mock_server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/v1/vulns/CVE-2024-0001"))
            .respond_with(
                ResponseTemplate::new(200)
                    .set_body_raw(vuln_json_of_len(TEST_LIMIT), "application/json"),
            )
            .mount(&mock_server)
            .await;

        let client = OsvClient::new_with_base_url(mock_server.uri(), Locale::En)
            .unwrap()
            .with_max_response_bytes(TEST_LIMIT);
        let vuln = client
            .fetch_vulnerability_details("CVE-2024-0001")
            .await
            .unwrap();
        assert_eq!(vuln.id, "CVE-2024-0001");
    }

    const V3_CRITICAL: &str = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H";
    const V4_CRITICAL: &str = "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N";

    fn convert(osv_json: serde_json::Value) -> Vulnerability {
        convert_for(osv_json, "pkg", "1.0")
    }

    fn convert_for(osv_json: serde_json::Value, name: &str, version: &str) -> Vulnerability {
        let osv_vuln: OsvVulnerability = serde_json::from_value(osv_json).unwrap();
        let package = Package::new(name.to_string(), version.to_string()).unwrap();
        OsvClient::new(Locale::En)
            .unwrap()
            .convert_to_vulnerability(&osv_vuln, &package)
            .unwrap()
    }

    // ---- Fixed-version selection in the batch path (#1218) ----

    fn pypi_affected(name: &str, ranges: serde_json::Value) -> serde_json::Value {
        serde_json::json!({
            "package": { "name": name, "ecosystem": "PyPI" },
            "ranges": ranges
        })
    }

    #[test]
    fn test_convert_git_range_first_yields_ecosystem_fixed_version() {
        // Shaped like certifi PYSEC-2024-230: the GIT range is listed first.
        let vuln = convert_for(
            serde_json::json!({
                "id": "PYSEC-2024-230",
                "affected": [pypi_affected("certifi", serde_json::json!([
                    { "type": "GIT", "repo": "https://github.com/certifi/python-certifi",
                      "events": [ { "introduced": "0" }, { "fixed": "bd8153872e9c6fc98f4023df9c2deaffea2fa463" } ] },
                    { "type": "ECOSYSTEM",
                      "events": [ { "introduced": "0" }, { "fixed": "2024.7.4" } ] }
                ]))]
            }),
            "certifi",
            "2023.7.22",
        );
        assert_eq!(vuln.fixed_version(), Some("2024.7.4"));
    }

    #[test]
    fn test_convert_multi_range_backport_selects_fix_of_matching_range() {
        // Shaped like urllib3 GHSA-34jh-p97f-mpxf: the 1.x backport range is listed first.
        let advisory = serde_json::json!({
            "id": "GHSA-34jh-p97f-mpxf",
            "affected": [pypi_affected("urllib3", serde_json::json!([
                { "type": "ECOSYSTEM", "events": [ { "introduced": "0" }, { "fixed": "1.26.19" } ] },
                { "type": "ECOSYSTEM", "events": [ { "introduced": "2.0.0" }, { "fixed": "2.2.2" } ] }
            ]))]
        });
        assert_eq!(
            convert_for(advisory.clone(), "urllib3", "2.0.4").fixed_version(),
            Some("2.2.2")
        );
        assert_eq!(
            convert_for(advisory, "urllib3", "1.26.18").fixed_version(),
            Some("1.26.19")
        );
    }

    #[test]
    fn test_convert_git_range_only_has_no_fixed_version() {
        let vuln = convert_for(
            serde_json::json!({
                "id": "PYSEC-git-only",
                "affected": [pypi_affected("foo", serde_json::json!([
                    { "type": "GIT", "repo": "https://example.invalid",
                      "events": [ { "introduced": "0" }, { "fixed": "abc123" } ] }
                ]))]
            }),
            "foo",
            "1.0",
        );
        assert_eq!(vuln.fixed_version(), None);
    }

    #[test]
    fn test_convert_locked_version_outside_every_range_has_no_fixed_version() {
        let vuln = convert_for(
            serde_json::json!({
                "id": "GHSA-outside",
                "affected": [pypi_affected("foo", serde_json::json!([
                    { "type": "ECOSYSTEM", "events": [ { "introduced": "0" }, { "fixed": "1.26.19" } ] }
                ]))]
            }),
            "foo",
            "2.0.4",
        );
        assert_eq!(vuln.fixed_version(), None);
    }

    #[test]
    fn test_convert_ignores_ranges_of_other_packages() {
        let vuln = convert_for(
            serde_json::json!({
                "id": "GHSA-other-pkg",
                "affected": [
                    pypi_affected("bar", serde_json::json!([
                        { "type": "ECOSYSTEM", "events": [ { "introduced": "0" }, { "fixed": "9.9" } ] }
                    ])),
                    pypi_affected("Foo_Pkg", serde_json::json!([
                        { "type": "ECOSYSTEM", "events": [ { "introduced": "0" }, { "fixed": "1.5" } ] }
                    ]))
                ]
            }),
            "foo-pkg",
            "1.0",
        );
        assert_eq!(vuln.fixed_version(), Some("1.5"));
    }

    #[test]
    fn test_convert_v4_only_scores_critical() {
        // Regression test for #958: a v4-only record used to get no score.
        let vuln = convert(serde_json::json!({
            "id": "GHSA-v4only",
            "severity": [{ "type": "CVSS_V4", "score": V4_CRITICAL }]
        }));
        assert_eq!(vuln.cvss_score().map(|s| s.value()), Some(9.3));
        assert_eq!(vuln.severity(), Severity::Critical);
    }

    #[test]
    fn test_convert_prefers_v3_when_both_present() {
        let vuln = convert(serde_json::json!({
            "id": "GHSA-both",
            "severity": [
                { "type": "CVSS_V4", "score": V4_CRITICAL },
                { "type": "CVSS_V3", "score": V3_CRITICAL }
            ]
        }));
        assert_eq!(vuln.cvss_score().map(|s| s.value()), Some(9.8));
    }

    #[test]
    fn test_convert_falls_back_to_v4_when_v3_malformed() {
        let vuln = convert(serde_json::json!({
            "id": "GHSA-badv3",
            "severity": [
                { "type": "CVSS_V3", "score": "CVSS:3.1/garbage" },
                { "type": "CVSS_V4", "score": V4_CRITICAL }
            ]
        }));
        assert_eq!(vuln.cvss_score().map(|s| s.value()), Some(9.3));
    }

    #[test]
    fn test_convert_unparseable_v4_uses_db_severity() {
        let vuln = convert(serde_json::json!({
            "id": "GHSA-badv4",
            "severity": [{ "type": "CVSS_V4", "score": "CVSS:4.0/garbage" }],
            "database_specific": { "severity": "HIGH" }
        }));
        assert!(vuln.cvss_score().is_none());
        assert_eq!(vuln.severity(), Severity::High);
    }

    // ---- AdvisoryRepository (#965) ----

    /// Shaped like the real OSV record for GHSA-j8r2-6x86-q33q (requests
    /// Proxy-Authorization leak), trimmed to the fields the mapping reads.
    fn ghsa_requests_fixture() -> serde_json::Value {
        serde_json::json!({
            "id": "GHSA-j8r2-6x86-q33q",
            "summary": "Unintended leak of Proxy-Authorization header in requests",
            "aliases": ["CVE-2023-32681", "PYSEC-2023-74"],
            "severity": [
                { "type": "CVSS_V3", "score": "CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:C/C:H/I:N/A:N" }
            ],
            "affected": [{
                "package": { "name": "requests", "ecosystem": "PyPI", "purl": "pkg:pypi/requests" },
                "ranges": [{
                    "type": "ECOSYSTEM",
                    "events": [ { "introduced": "2.3.0" }, { "fixed": "2.31.0" } ]
                }],
                "versions": ["2.3.0", "2.30.0"]
            }]
        })
    }

    /// Shaped like a cvelistV5-generated CVE record: no `package`, GIT ranges only.
    fn cve_sourced_fixture() -> serde_json::Value {
        serde_json::json!({
            "id": "CVE-2023-32681",
            "aliases": ["GHSA-j8r2-6x86-q33q", "PYSEC-2023-74"],
            "summary": "Requests leaks Proxy-Authorization headers",
            "affected": [{
                "ranges": [{
                    "type": "GIT",
                    "repo": "https://github.com/psf/requests",
                    "events": [ { "introduced": "0" }, { "fixed": "74ea7cf7a6a27a4eeb2ae24e162bcc942a6706d5" } ]
                }]
            }]
        })
    }

    async fn fetch_advisory_from(id: &str, response: ResponseTemplate) -> Result<Option<Advisory>> {
        let mock_server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path(format!("/v1/vulns/{id}")))
            .respond_with(response)
            .mount(&mock_server)
            .await;
        let client = OsvClient::new_with_base_url(mock_server.uri(), Locale::En).unwrap();
        client.fetch_advisory(id).await
    }

    fn range(introduced: Option<&str>, fixed: Option<&str>, last: Option<&str>) -> AffectedRange {
        AffectedRange {
            introduced: introduced.map(String::from),
            fixed: fixed.map(String::from),
            last_affected: last.map(String::from),
        }
    }

    #[tokio::test]
    async fn test_fetch_advisory_ghsa_maps_pypi_package_and_range() {
        let advisory = fetch_advisory_from(
            "GHSA-j8r2-6x86-q33q",
            ResponseTemplate::new(200).set_body_json(ghsa_requests_fixture()),
        )
        .await
        .unwrap()
        .unwrap();

        assert_eq!(advisory.id, "GHSA-j8r2-6x86-q33q");
        assert!(advisory.aliases.contains(&"CVE-2023-32681".to_string()));
        assert_eq!(advisory.severity, Some(Severity::Medium));
        assert_eq!(advisory.affected.len(), 1);
        let package = &advisory.affected[0];
        assert_eq!(package.name, "requests");
        assert_eq!(
            package.ranges,
            vec![range(Some("2.3.0"), Some("2.31.0"), None)]
        );
        assert_eq!(package.versions, vec!["2.3.0", "2.30.0"]);
    }

    #[tokio::test]
    async fn test_fetch_advisory_cve_sourced_has_no_packages_but_keeps_aliases() {
        let advisory = fetch_advisory_from(
            "CVE-2023-32681",
            ResponseTemplate::new(200).set_body_json(cve_sourced_fixture()),
        )
        .await
        .unwrap()
        .unwrap();

        assert!(advisory.affected.is_empty());
        assert_eq!(
            advisory.aliases,
            vec!["GHSA-j8r2-6x86-q33q", "PYSEC-2023-74"]
        );
        assert_eq!(advisory.severity, None);
    }

    #[tokio::test]
    async fn test_fetch_advisory_not_found_is_none() {
        let result = fetch_advisory_from("GHSA-xxxx-xxxx-xxxx", ResponseTemplate::new(404))
            .await
            .unwrap();
        assert!(result.is_none());
    }

    #[tokio::test]
    async fn test_fetch_advisory_server_error_is_err() {
        let err = fetch_advisory_from("GHSA-xxxx-xxxx-xxxx", ResponseTemplate::new(500))
            .await
            .unwrap_err();
        assert!(err.to_string().contains("500"), "unexpected error: {err}");
    }

    #[tokio::test]
    async fn test_fetch_advisory_network_error_is_err() {
        // Nothing listens on port 1, so the connection is refused.
        let client = OsvClient::new_with_base_url("http://127.0.0.1:1", Locale::En).unwrap();
        assert!(client.fetch_advisory("GHSA-j8r2-6x86-q33q").await.is_err());
    }

    #[tokio::test]
    async fn test_fetch_advisory_rejects_invalid_id() {
        let client = OsvClient::new_with_base_url("http://127.0.0.1:1", Locale::En).unwrap();
        assert!(client.fetch_advisory("../v1/querybatch").await.is_err());
    }

    #[tokio::test]
    async fn test_fetch_vulnerability_details_404_is_still_err() {
        // The batch path's contract is unchanged: a 404 there is an error.
        let mock_server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/v1/vulns/CVE-2024-0001"))
            .respond_with(ResponseTemplate::new(404))
            .mount(&mock_server)
            .await;
        let client = OsvClient::new_with_base_url(mock_server.uri(), Locale::En).unwrap();
        let err = client
            .fetch_vulnerability_details("CVE-2024-0001")
            .await
            .unwrap_err();
        assert_eq!(
            err.to_string(),
            "OSV API returned status code 404 Not Found for vulnerability CVE-2024-0001"
        );
    }
}
