//! OSV batch query (`/v1/querybatch`), including pagination (#1293).
//!
//! Everything here fails closed: a batch result that cannot be obtained in full
//! is an error, because a missing entry would read as "no vulnerabilities".

use super::dto::{
    OsvBatchQuery, OsvBatchResponse, OsvPackage, OsvQuery, OsvResult, OsvVulnerability,
};
use super::OsvClient;
use crate::sbom_generation::domain::Package;
use crate::shared::response_size_guard;
use crate::shared::Result;
use std::time::Duration;

impl OsvClient {
    /// Fetches all vulnerabilities of `packages`, following pagination.
    ///
    /// The result has exactly one entry per package, in the same order.
    ///
    /// OSV paginates each result on its own, so a follow-up request repeats only
    /// the packages whose result carried a token. The token alone decides whether
    /// a result is complete: OSV may send one without any vulnerabilities.
    ///
    /// # Errors
    /// Returns an error if any page cannot be fetched, or if the results are
    /// still incomplete after `max_batch_pages` requests.
    pub(super) async fn fetch_all_pages(
        &self,
        packages: &[Package],
    ) -> Result<Vec<Vec<OsvVulnerability>>> {
        let mut vulns_per_package: Vec<Vec<OsvVulnerability>> = Vec::new();
        vulns_per_package.resize_with(packages.len(), Vec::new);

        // (index into `packages`, page token) of every incomplete result
        let mut pending: Vec<(usize, Option<String>)> =
            (0..packages.len()).map(|index| (index, None)).collect();

        for page in 0..self.max_batch_pages {
            if pending.is_empty() {
                return Ok(vulns_per_package);
            }
            if page > 0 {
                tokio::time::sleep(Duration::from_millis(Self::RATE_LIMIT_MS)).await;
            }

            let indices: Vec<usize> = pending.iter().map(|(index, _)| *index).collect();
            let queries = pending
                .into_iter()
                .map(|(index, token)| build_query(&packages[index], token))
                .collect();

            pending = Vec::new();
            for (index, result) in indices.into_iter().zip(self.fetch_batch(queries).await?) {
                vulns_per_package[index].extend(result.vulns);
                if let Some(token) = result.next_page_token.filter(|token| !token.is_empty()) {
                    pending.push((index, Some(token)));
                }
            }
        }

        if !pending.is_empty() {
            anyhow::bail!(
                "OSV batch query is still incomplete after {} pages",
                self.max_batch_pages
            );
        }
        Ok(vulns_per_package)
    }

    /// Sends one batch query and returns one result per query, in order.
    ///
    /// # Errors
    /// Returns an error if the request fails, or if the number of results differs
    /// from the number of queries: results are matched to queries by position.
    async fn fetch_batch(&self, queries: Vec<OsvQuery>) -> Result<Vec<OsvResult>> {
        let query_count = queries.len();
        let batch_query = OsvBatchQuery { queries };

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
        let results = serde_json::from_slice::<OsvBatchResponse>(&bytes)?.results;

        if results.len() != query_count {
            anyhow::bail!(
                "OSV batch query returned {} results for {} queries",
                results.len(),
                query_count
            );
        }
        Ok(results)
    }
}

/// Builds the query for one package, continuing at `page_token` if given.
fn build_query(package: &Package, page_token: Option<String>) -> OsvQuery {
    OsvQuery {
        package: OsvPackage {
            name: package.name().to_string(),
            ecosystem: "PyPI".to_string(),
        },
        version: package.version().to_string(),
        page_token,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::i18n::Locale;
    use serde_json::{json, Value};
    use wiremock::matchers::{body_json, method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    /// Small limit, so the size tests never serve production-sized bodies (#1004).
    const TEST_LIMIT: usize = 1024;

    fn package(name: &str) -> Package {
        Package::new(name.to_string(), "1.0.0".to_string()).unwrap()
    }

    fn client(mock_server: &MockServer) -> OsvClient {
        OsvClient::new_with_base_url(mock_server.uri(), Locale::En).unwrap()
    }

    fn query(name: &str, page_token: Option<&str>) -> Value {
        let mut query = json!({
            "package": { "name": name, "ecosystem": "PyPI" },
            "version": "1.0.0"
        });
        if let Some(token) = page_token {
            query["page_token"] = json!(token);
        }
        query
    }

    /// Answers exactly `queries` with `response`, and expects it once.
    async fn mount_page(mock_server: &MockServer, queries: Value, response: ResponseTemplate) {
        Mock::given(method("POST"))
            .and(path("/v1/querybatch"))
            .and(body_json(json!({ "queries": queries })))
            .respond_with(response)
            .expect(1)
            .mount(mock_server)
            .await;
    }

    fn results(results: Value) -> ResponseTemplate {
        ResponseTemplate::new(200).set_body_json(json!({ "results": results }))
    }

    fn ids(vulns_per_package: &[Vec<OsvVulnerability>]) -> Vec<Vec<&str>> {
        vulns_per_package
            .iter()
            .map(|vulns| vulns.iter().map(|v| v.id.as_str()).collect())
            .collect()
    }

    #[tokio::test]
    async fn test_fetch_all_pages_requeries_only_the_incomplete_package() {
        let mock_server = MockServer::start().await;
        mount_page(
            &mock_server,
            json!([query("a", None), query("b", None), query("c", None)]),
            results(json!([
                { "vulns": [{ "id": "A-1" }] },
                { "vulns": [{ "id": "B-1" }], "next_page_token": "t1" },
                {}
            ])),
        )
        .await;
        // A token without vulnerabilities must not end the pagination.
        mount_page(
            &mock_server,
            json!([query("b", Some("t1"))]),
            results(json!([{ "next_page_token": "t2" }])),
        )
        .await;
        // An empty token does.
        mount_page(
            &mock_server,
            json!([query("b", Some("t2"))]),
            results(json!([{ "vulns": [{ "id": "B-2" }], "next_page_token": "" }])),
        )
        .await;

        let vulns = client(&mock_server)
            .fetch_all_pages(&[package("a"), package("b"), package("c")])
            .await
            .unwrap();

        assert_eq!(ids(&vulns), vec![vec!["A-1"], vec!["B-1", "B-2"], vec![]]);
    }

    #[tokio::test]
    async fn test_fetch_all_pages_failed_follow_up_page_is_error() {
        for follow_up in [ResponseTemplate::new(400), results(json!([]))] {
            let mock_server = MockServer::start().await;
            mount_page(
                &mock_server,
                json!([query("a", None)]),
                results(json!([{ "vulns": [{ "id": "A-1" }], "next_page_token": "t1" }])),
            )
            .await;
            mount_page(&mock_server, json!([query("a", Some("t1"))]), follow_up).await;

            let result = client(&mock_server).fetch_all_pages(&[package("a")]).await;

            assert!(result.is_err());
        }
    }

    #[tokio::test]
    async fn test_fetch_all_pages_endless_pagination_is_error() {
        let mock_server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/v1/querybatch"))
            .respond_with(results(json!([{ "next_page_token": "again" }])))
            .expect(2)
            .mount(&mock_server)
            .await;

        let err = client(&mock_server)
            .with_max_batch_pages(2)
            .fetch_all_pages(&[package("a")])
            .await
            .unwrap_err();

        assert!(err.to_string().contains("incomplete after 2 pages"));
    }

    #[tokio::test]
    async fn test_fetch_all_pages_completing_on_last_allowed_page_is_ok() {
        let mock_server = MockServer::start().await;
        mount_page(
            &mock_server,
            json!([query("a", None)]),
            results(json!([{ "vulns": [{ "id": "A-1" }] }])),
        )
        .await;

        let vulns = client(&mock_server)
            .with_max_batch_pages(1)
            .fetch_all_pages(&[package("a")])
            .await
            .unwrap();

        assert_eq!(ids(&vulns), vec![vec!["A-1"]]);
    }

    #[tokio::test]
    async fn test_fetch_batch_result_count_mismatch_is_error() {
        for (response, count) in [(json!([{}]), 1), (json!([{}, {}, {}]), 3)] {
            let mock_server = MockServer::start().await;
            let queries = json!([query("a", None), query("b", None)]);
            mount_page(&mock_server, queries, results(response)).await;

            let err = client(&mock_server)
                .fetch_batch(vec![
                    build_query(&package("a"), None),
                    build_query(&package("b"), None),
                ])
                .await
                .unwrap_err();

            let expected = format!("returned {count} results for 2 queries");
            assert!(err.to_string().contains(&expected), "{err}");
        }
    }

    /// Builds a valid batch response of exactly `total_len` bytes, so an error
    /// proves that the size guard fired rather than a parse failure.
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
        let err = client
            .fetch_batch(vec![build_query(&package("requests"), None)])
            .await
            .unwrap_err();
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
        let results = client
            .fetch_batch(vec![build_query(&package("requests"), None)])
            .await
            .unwrap();
        assert_eq!(results.len(), 1);
        assert_eq!(results[0].vulns.len(), 1);
    }
}
