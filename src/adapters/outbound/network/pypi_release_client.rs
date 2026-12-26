use super::pypi_version_endpoint;
use crate::ports::outbound::yanked_status_repository::{YankedStatus, YankedStatusRepository};
use crate::ports::outbound::ReleaseRepository;
use crate::sbom_generation::domain::advisory::ReleaseStatus;
use crate::shared::Result;
use async_trait::async_trait;
use chrono::{DateTime, Utc};
use serde::Deserialize;

#[derive(Debug, Default, Deserialize)]
struct PyPiReleaseInfo {
    #[serde(default)]
    yanked: bool,
    #[serde(default)]
    yanked_reason: Option<String>,
}

#[derive(Debug, Default, Deserialize)]
struct PyPiReleaseFile {
    #[serde(default)]
    yanked: bool,
    /// Kept as a string so that a malformed timestamp cannot fail the whole
    /// response, which `release_status` and `fetch_yanked_status` also parse.
    #[serde(default)]
    upload_time_iso_8601: Option<String>,
}

#[derive(Debug, Default, Deserialize)]
struct PyPiVersionResponse {
    #[serde(default)]
    info: PyPiReleaseInfo,
    #[serde(default)]
    urls: Vec<PyPiReleaseFile>,
}

/// PyPiReleaseClient adapter for querying release metadata of a specific version on PyPI
///
/// Queries the version-level endpoint (`/pypi/{name}/{version}/json`) and
/// classifies the version as released, yanked, or not found. Used by
/// `--incident` mode to decide whether a fixed version is installable. Also
/// reports the version's yanked reason and its latest file upload time.
#[derive(Clone)]
pub struct PyPiReleaseClient {
    client: reqwest::Client,
    base_url: String,
    max_response_bytes: usize,
}

impl PyPiReleaseClient {
    const MAX_RETRIES: u32 = 3;
    // 10 MB — well above any realistic PyPI release metadata response
    const MAX_RESPONSE_BYTES: usize = 10 * 1024 * 1024;

    /// Shared constructor logic for [`Self::new`] and [`Self::new_with_base_url`].
    fn build(base_url: String) -> Result<Self> {
        let client = pypi_version_endpoint::build_client(pypi_version_endpoint::DEFAULT_TIMEOUT)?;
        Ok(Self {
            client,
            base_url,
            max_response_bytes: Self::MAX_RESPONSE_BYTES,
        })
    }

    /// Creates a new PyPI release client with default configuration
    ///
    /// # Errors
    /// Returns an error if the underlying HTTP client fails to build.
    pub fn new() -> Result<Self> {
        Self::build("https://pypi.org".to_string())
    }

    /// Creates a client pointed at a custom base URL (e.g. a wiremock server),
    /// for tests only.
    #[cfg(test)]
    fn new_with_base_url(base_url: impl Into<String>) -> Result<Self> {
        Self::build(base_url.into())
    }

    /// Overrides the response-size limit, so tests can exercise the boundary
    /// without serving multi-megabyte bodies.
    #[cfg(test)]
    fn with_max_response_bytes(mut self, max_response_bytes: usize) -> Self {
        self.max_response_bytes = max_response_bytes;
        self
    }

    /// Fetches the version-level metadata; HTTP 404 is `Ok(None)`.
    ///
    /// Returning 404 as a success (rather than an error) is what keeps
    /// `fetch_with_retry` from retrying a definitive "not published" answer.
    async fn fetch_from_pypi(
        &self,
        package_name: &str,
        version: &str,
    ) -> Result<Option<PyPiVersionResponse>> {
        let Some(bytes) = pypi_version_endpoint::fetch_version_json(
            &self.client,
            &self.base_url,
            package_name,
            version,
            self.max_response_bytes,
            "PyPI release metadata",
        )
        .await?
        else {
            return Ok(None);
        };
        Ok(Some(serde_json::from_slice::<PyPiVersionResponse>(&bytes)?))
    }

    /// Runs [`Self::fetch_from_pypi`] with the shared retry policy.
    async fn fetch_with_retry(
        &self,
        package_name: &str,
        version: &str,
    ) -> Result<Option<PyPiVersionResponse>> {
        crate::shared::http_retry::fetch_with_retry(Self::MAX_RETRIES, || {
            self.fetch_from_pypi(package_name, version)
        })
        .await
    }

    /// Builds the error for a version that PyPI does not know (HTTP 404).
    fn version_not_found(package_name: &str, version: &str) -> anyhow::Error {
        anyhow::anyhow!("Package version not found on PyPI: {package_name}=={version}")
    }

    /// A version is yanked when PyPI marks the release yanked, or when it has
    /// files and every one of them is yanked. A partially yanked release is
    /// still installable, so it counts as released.
    fn classify(response: &PyPiVersionResponse) -> ReleaseStatus {
        let all_files_yanked =
            !response.urls.is_empty() && response.urls.iter().all(|file| file.yanked);
        if response.info.yanked || all_files_yanked {
            ReleaseStatus::Yanked
        } else {
            ReleaseStatus::Released
        }
    }

    /// Returns the latest `upload_time_iso_8601` across the version's files.
    ///
    /// PyPI reports upload times only per file (`urls[]`), not in `info`.
    /// Missing and malformed timestamps are skipped.
    fn parse_latest_upload_time(response: &PyPiVersionResponse) -> Option<DateTime<Utc>> {
        response
            .urls
            .iter()
            .filter_map(|file| file.upload_time_iso_8601.as_deref())
            .filter_map(|s| DateTime::parse_from_rfc3339(s).ok())
            .map(|dt| dt.with_timezone(&Utc))
            .max()
    }
}

#[async_trait]
impl ReleaseRepository for PyPiReleaseClient {
    async fn release_status(&self, package_name: &str, version: &str) -> Result<ReleaseStatus> {
        let response = self.fetch_with_retry(package_name, version).await?;
        Ok(response.map_or(ReleaseStatus::NotFound, |r| Self::classify(&r)))
    }

    async fn latest_upload_time(
        &self,
        package_name: &str,
        version: &str,
    ) -> Result<Option<DateTime<Utc>>> {
        self.fetch_with_retry(package_name, version)
            .await?
            .map(|r| Self::parse_latest_upload_time(&r))
            .ok_or_else(|| Self::version_not_found(package_name, version))
    }
}

#[async_trait]
impl YankedStatusRepository for PyPiReleaseClient {
    async fn fetch_yanked_status(&self, package_name: &str, version: &str) -> Result<YankedStatus> {
        let response = self.fetch_with_retry(package_name, version).await?;
        match response {
            Some(r) => {
                let reason = r.info.yanked_reason.filter(|s| !s.is_empty());
                Ok(YankedStatus {
                    yanked: r.info.yanked,
                    reason,
                })
            }
            None => Err(Self::version_not_found(package_name, version)),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use wiremock::matchers::{method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    const RELEASE_PATH: &str = "/pypi/requests/2.31.0/json";
    const YANKED_PATH: &str = "/pypi/requests/2.32.0/json";

    /// Small limit for the response-size tests, so they never serve the
    /// production-sized (10 MiB) bodies that made them flaky (#1004).
    const TEST_LIMIT: usize = 1024;

    async fn status_for(body: serde_json::Value) -> ReleaseStatus {
        let mock_server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path(RELEASE_PATH))
            .respond_with(ResponseTemplate::new(200).set_body_json(body))
            .mount(&mock_server)
            .await;

        let client = PyPiReleaseClient::new_with_base_url(mock_server.uri()).unwrap();
        client.release_status("requests", "2.31.0").await.unwrap()
    }

    #[test]
    fn test_pypi_release_client_creation() {
        assert!(PyPiReleaseClient::new().is_ok());
    }

    #[test]
    fn test_production_response_limit_is_10_mib() {
        let client = PyPiReleaseClient::new().unwrap();
        // A literal, not `MAX_RESPONSE_BYTES`, so changing the const fails here.
        assert_eq!(client.max_response_bytes, 10 * 1024 * 1024);
    }

    #[tokio::test]
    async fn test_release_status_released() {
        let status = status_for(serde_json::json!({
            "info": { "name": "requests", "version": "2.31.0", "yanked": false },
            "urls": [
                { "filename": "requests-2.31.0-py3-none-any.whl", "yanked": false },
                { "filename": "requests-2.31.0.tar.gz", "yanked": false }
            ]
        }))
        .await;
        assert_eq!(status, ReleaseStatus::Released);
    }

    #[tokio::test]
    async fn test_release_status_yanked_via_info() {
        let status = status_for(serde_json::json!({
            "info": { "name": "requests", "version": "2.31.0", "yanked": true },
            "urls": [
                { "filename": "requests-2.31.0-py3-none-any.whl", "yanked": true }
            ]
        }))
        .await;
        assert_eq!(status, ReleaseStatus::Yanked);
    }

    #[tokio::test]
    async fn test_release_status_yanked_when_every_file_yanked() {
        let status = status_for(serde_json::json!({
            "info": { "yanked": false },
            "urls": [
                { "filename": "a.whl", "yanked": true },
                { "filename": "a.tar.gz", "yanked": true }
            ]
        }))
        .await;
        assert_eq!(status, ReleaseStatus::Yanked);
    }

    #[tokio::test]
    async fn test_release_status_partially_yanked_is_released() {
        let status = status_for(serde_json::json!({
            "info": { "yanked": false },
            "urls": [
                { "filename": "a.whl", "yanked": true },
                { "filename": "a.tar.gz", "yanked": false }
            ]
        }))
        .await;
        assert_eq!(status, ReleaseStatus::Released);
    }

    #[tokio::test]
    async fn test_release_status_no_files_is_released() {
        let status = status_for(serde_json::json!({ "info": {}, "urls": [] })).await;
        assert_eq!(status, ReleaseStatus::Released);
    }

    #[tokio::test]
    async fn test_release_status_not_found_is_not_retried() {
        let mock_server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path(RELEASE_PATH))
            .respond_with(ResponseTemplate::new(404))
            .expect(1)
            .mount(&mock_server)
            .await;

        let client = PyPiReleaseClient::new_with_base_url(mock_server.uri()).unwrap();
        let status = client.release_status("requests", "2.31.0").await.unwrap();
        assert_eq!(status, ReleaseStatus::NotFound);
    }

    #[tokio::test]
    async fn test_release_status_server_error_is_retried_then_err() {
        // A 5xx must surface as an error, never as NotFound: the domain treats
        // an unknown release status differently from "not published".
        let mock_server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path(RELEASE_PATH))
            .respond_with(ResponseTemplate::new(500))
            .expect(PyPiReleaseClient::MAX_RETRIES as u64)
            .mount(&mock_server)
            .await;

        let client = PyPiReleaseClient::new_with_base_url(mock_server.uri()).unwrap();
        let err = client
            .release_status("requests", "2.31.0")
            .await
            .unwrap_err();
        assert!(err.to_string().contains("500"), "unexpected error: {err}");
    }

    #[tokio::test]
    async fn test_release_status_invalid_version_rejected() {
        let client = PyPiReleaseClient::new_with_base_url("http://127.0.0.1:1").unwrap();
        assert!(client.release_status("requests", "../x").await.is_err());
    }

    #[tokio::test]
    async fn test_release_status_rejects_oversized_response_without_retry() {
        let mock_server = MockServer::start().await;
        let body = vec![b' '; TEST_LIMIT + 1];
        Mock::given(method("GET"))
            .and(path(RELEASE_PATH))
            .respond_with(ResponseTemplate::new(200).set_body_raw(body, "application/json"))
            .expect(1)
            .mount(&mock_server)
            .await;

        let client = PyPiReleaseClient::new_with_base_url(mock_server.uri())
            .unwrap()
            .with_max_response_bytes(TEST_LIMIT);
        let err = client
            .release_status("requests", "2.31.0")
            .await
            .unwrap_err();
        let msg = err.to_string();
        assert!(msg.contains("too large"), "unexpected error: {msg}");
        assert!(
            msg.contains("PyPI release metadata"),
            "unexpected error: {msg}"
        );
    }

    // --- latest_upload_time tests ---

    fn latest_upload_time_of(urls: serde_json::Value) -> Option<String> {
        let response: PyPiVersionResponse =
            serde_json::from_value(serde_json::json!({ "info": {}, "urls": urls })).unwrap();
        PyPiReleaseClient::parse_latest_upload_time(&response).map(|dt| dt.to_rfc3339())
    }

    #[test]
    fn test_parse_latest_upload_time_single_file_keeps_sub_day_precision() {
        let time = latest_upload_time_of(serde_json::json!([
            { "upload_time_iso_8601": "2023-05-22T15:12:44.175995Z" }
        ]));
        assert_eq!(time.as_deref(), Some("2023-05-22T15:12:44.175995+00:00"));
    }

    #[test]
    fn test_parse_latest_upload_time_multiple_files_returns_latest() {
        let time = latest_upload_time_of(serde_json::json!([
            { "upload_time_iso_8601": "2024-08-18T21:39:07Z" },
            { "upload_time_iso_8601": "2024-11-02T08:00:00Z" },
            { "upload_time_iso_8601": "2024-08-18T22:13:47Z" }
        ]));
        assert_eq!(time.as_deref(), Some("2024-11-02T08:00:00+00:00"));
    }

    #[test]
    fn test_parse_latest_upload_time_offset_is_normalized_to_utc() {
        let time = latest_upload_time_of(serde_json::json!([
            { "upload_time_iso_8601": "2024-01-02T03:00:00+09:00" }
        ]));
        assert_eq!(time.as_deref(), Some("2024-01-01T18:00:00+00:00"));
    }

    #[test]
    fn test_parse_latest_upload_time_without_usable_timestamp_is_none() {
        for urls in [
            serde_json::json!([]),
            serde_json::json!([{ "upload_time_iso_8601": null }]),
            serde_json::json!([{ "filename": "a.whl" }]),
            serde_json::json!([{ "upload_time_iso_8601": "not-a-date" }]),
        ] {
            assert_eq!(latest_upload_time_of(urls.clone()), None, "urls: {urls}");
        }
    }

    #[test]
    fn test_parse_latest_upload_time_skips_unusable_entries() {
        let time = latest_upload_time_of(serde_json::json!([
            { "upload_time_iso_8601": "not-a-date" },
            { "upload_time_iso_8601": "2024-05-20T16:08:19Z" },
            { "upload_time_iso_8601": null }
        ]));
        assert_eq!(time.as_deref(), Some("2024-05-20T16:08:19+00:00"));
    }

    /// Serves `response` for `RELEASE_PATH`, expecting `calls` requests, and
    /// returns the port's answer.
    async fn fetch_latest_upload_time(
        response: ResponseTemplate,
        calls: u64,
    ) -> Result<Option<DateTime<Utc>>> {
        let mock_server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path(RELEASE_PATH))
            .respond_with(response)
            .expect(calls)
            .mount(&mock_server)
            .await;

        let client = PyPiReleaseClient::new_with_base_url(mock_server.uri()).unwrap();
        client.latest_upload_time("requests", "2.31.0").await
    }

    #[tokio::test]
    async fn test_latest_upload_time_returns_time_of_requested_version() {
        let body = serde_json::json!({
            "info": { "name": "requests", "version": "2.31.0" },
            "urls": [
                { "upload_time_iso_8601": "2023-05-22T15:12:42Z" },
                { "upload_time_iso_8601": "2023-05-22T15:12:44Z" }
            ]
        });
        let time = fetch_latest_upload_time(ResponseTemplate::new(200).set_body_json(body), 1)
            .await
            .unwrap();
        assert_eq!(
            time.map(|dt| dt.to_rfc3339()).as_deref(),
            Some("2023-05-22T15:12:44+00:00")
        );
    }

    #[tokio::test]
    async fn test_latest_upload_time_unknown_is_ok_none() {
        let body = serde_json::json!({ "info": {}, "urls": [{ "upload_time_iso_8601": null }] });
        let time = fetch_latest_upload_time(ResponseTemplate::new(200).set_body_json(body), 1)
            .await
            .unwrap();
        assert_eq!(time, None);
    }

    #[tokio::test]
    async fn test_latest_upload_time_not_found_is_error_without_retry() {
        let err = fetch_latest_upload_time(ResponseTemplate::new(404), 1)
            .await
            .unwrap_err();
        assert!(
            err.to_string().contains("not found"),
            "unexpected error: {err}"
        );
    }

    #[tokio::test]
    async fn test_latest_upload_time_server_error_is_retried_then_err() {
        let err = fetch_latest_upload_time(
            ResponseTemplate::new(500),
            PyPiReleaseClient::MAX_RETRIES as u64,
        )
        .await
        .unwrap_err();
        assert!(err.to_string().contains("500"), "unexpected error: {err}");
    }

    #[tokio::test]
    async fn test_latest_upload_time_invalid_version_rejected() {
        let client = PyPiReleaseClient::new_with_base_url("http://127.0.0.1:1").unwrap();
        assert!(client.latest_upload_time("requests", "../x").await.is_err());
    }

    #[tokio::test]
    async fn test_release_status_unaffected_by_malformed_upload_time() {
        let status = status_for(serde_json::json!({
            "info": { "yanked": false },
            "urls": [{ "yanked": false, "upload_time_iso_8601": "not-a-date" }]
        }))
        .await;
        assert_eq!(status, ReleaseStatus::Released);
    }

    // --- YankedStatusRepository tests ---

    async fn yanked_status_for(body: serde_json::Value) -> YankedStatus {
        let mock_server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path(YANKED_PATH))
            .respond_with(ResponseTemplate::new(200).set_body_json(body))
            .mount(&mock_server)
            .await;

        let client = PyPiReleaseClient::new_with_base_url(mock_server.uri()).unwrap();
        client
            .fetch_yanked_status("requests", "2.32.0")
            .await
            .unwrap()
    }

    #[tokio::test]
    async fn test_yanked_status_yanked_with_reason() {
        let status = yanked_status_for(serde_json::json!({
            "info": {
                "yanked": true,
                "yanked_reason": "Yanked due to conflicts with CVE-2024-35195 mitigation"
            },
            "urls": []
        }))
        .await;
        assert!(status.yanked);
        assert_eq!(
            status.reason.as_deref(),
            Some("Yanked due to conflicts with CVE-2024-35195 mitigation")
        );
    }

    #[tokio::test]
    async fn test_yanked_status_yanked_with_null_reason() {
        let status = yanked_status_for(serde_json::json!({
            "info": { "yanked": true, "yanked_reason": null },
            "urls": []
        }))
        .await;
        assert!(status.yanked);
        assert!(status.reason.is_none());
    }

    #[tokio::test]
    async fn test_yanked_status_yanked_with_empty_reason() {
        let status = yanked_status_for(serde_json::json!({
            "info": { "yanked": true, "yanked_reason": "" },
            "urls": []
        }))
        .await;
        assert!(status.yanked);
        assert!(status.reason.is_none());
    }

    #[tokio::test]
    async fn test_yanked_status_not_yanked() {
        let status = yanked_status_for(serde_json::json!({
            "info": { "yanked": false, "yanked_reason": null },
            "urls": []
        }))
        .await;
        assert!(!status.yanked);
        assert!(status.reason.is_none());
    }

    #[tokio::test]
    async fn test_yanked_status_unaffected_by_malformed_upload_time() {
        let status = yanked_status_for(serde_json::json!({
            "info": { "yanked": true, "yanked_reason": "broken" },
            "urls": [{ "yanked": true, "upload_time_iso_8601": "not-a-date" }]
        }))
        .await;
        assert!(status.yanked);
        assert_eq!(status.reason.as_deref(), Some("broken"));
    }

    #[tokio::test]
    async fn test_yanked_status_404_is_error() {
        let mock_server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path(YANKED_PATH))
            .respond_with(ResponseTemplate::new(404))
            .expect(1)
            .mount(&mock_server)
            .await;

        let client = PyPiReleaseClient::new_with_base_url(mock_server.uri()).unwrap();
        let err = client
            .fetch_yanked_status("requests", "2.32.0")
            .await
            .unwrap_err();
        assert!(
            err.to_string().contains("not found"),
            "unexpected error: {err}"
        );
    }

    #[tokio::test]
    async fn test_yanked_status_existing_release_status_unchanged() {
        let status = status_for(serde_json::json!({
            "info": { "name": "requests", "version": "2.31.0", "yanked": true, "yanked_reason": "some reason" },
            "urls": [{ "filename": "a.whl", "yanked": true }]
        }))
        .await;
        assert_eq!(status, ReleaseStatus::Yanked);
    }
}
