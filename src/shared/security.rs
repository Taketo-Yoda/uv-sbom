use crate::shared::error::SbomError;
use crate::shared::Result;
use std::fs::{self, File, Metadata, OpenOptions};
use std::io::Read;
use std::path::{Path, PathBuf};

/// Maximum file size for security (100 MB)
/// This prevents DoS attacks via excessively large files
pub const MAX_FILE_SIZE: u64 = 100 * 1024 * 1024;

/// Result of file validation containing metadata for reuse
///
/// This struct allows callers to reuse the metadata obtained during validation,
/// avoiding redundant filesystem calls.
#[derive(Debug)]
pub struct FileValidationResult {
    pub metadata: Metadata,
}

/// Validates a file path and returns metadata for reuse.
///
/// This function combines multiple validation checks into a single operation:
/// - Verifies the path is not a symbolic link
/// - Verifies the path points to a regular file
/// - Validates file size is within limits
///
/// # Arguments
/// * `path` - The path to validate
/// * `file_description` - Description of the file for error messages
/// * `max_size` - Maximum allowed file size in bytes
///
/// # Returns
/// `FileValidationResult` containing the file metadata on success
///
/// # Errors
/// Returns `SbomError::SecurityError` for symlinks or non-files
/// Returns `SbomError::FileTooLarge` for size violations
/// Returns `SbomError::FileReadError` for metadata read failures
pub fn validate_and_get_metadata(
    path: &Path,
    file_description: &str,
    max_size: u64,
) -> Result<FileValidationResult> {
    // Get metadata once and reuse it for all checks
    let metadata = fs::symlink_metadata(path).map_err(|e| SbomError::FileReadError {
        path: path.to_path_buf(),
        details: format!("Failed to read {} metadata: {}", file_description, e),
    })?;

    // Security check: Reject symbolic links
    if metadata.is_symlink() {
        return Err(symlink_error(path, file_description).into());
    }

    // Security check: Must be a regular file
    if !metadata.is_file() {
        return Err(not_regular_file_error(path, file_description).into());
    }

    // Security check: File size limit
    if metadata.len() > max_size {
        return Err(SbomError::FileTooLarge {
            path: path.to_path_buf(),
            description: file_description.to_string(),
            size: metadata.len(),
            max: max_size,
        }
        .into());
    }

    Ok(FileValidationResult { metadata })
}

/// Reads a file with comprehensive security checks.
///
/// This function provides:
/// - Symlink rejection
/// - File type validation
/// - File size limits
/// - TOCTOU mitigation by verifying metadata after opening
/// - A bounded read: at most `max_size` bytes are read, so a file that grows
///   after the metadata checks is rejected instead of read without limit (#1301)
/// - On unix, closing the validation-to-open swap window: the file is opened
///   with `O_NOFOLLOW | O_NONBLOCK` and its device/inode must match the
///   validated path (#1414)
///
/// # Arguments
/// * `path` - The path to the file to read
/// * `file_description` - Description of the file for error messages
/// * `max_size` - Maximum allowed file size in bytes
///
/// # Returns
/// The file contents as a String
///
/// # Errors
/// Returns `SbomError::SecurityError` for symlinks, non-regular files, or a
/// file that changed after validation; `SbomError::FileTooLarge` for size
/// violations; `SbomError::FileReadError` for I/O or UTF-8 failures
pub fn read_file_with_security(
    path: &Path,
    file_description: &str,
    max_size: u64,
) -> Result<String> {
    // Validate and get initial metadata
    let validation = validate_and_get_metadata(path, file_description, max_size)?;

    let file = open_validated(path, file_description, &validation.metadata)?;

    read_bounded_to_string(file, path, file_description, max_size)
}

fn symlink_error(path: &Path, file_description: &str) -> SbomError {
    SbomError::SecurityError {
        path: path.to_path_buf(),
        reason: format!("{} is a symbolic link", file_description),
        hint: "For security reasons, symbolic links are not allowed. Use a regular file instead."
            .to_string(),
    }
}

fn not_regular_file_error(path: &Path, file_description: &str) -> SbomError {
    SbomError::SecurityError {
        path: path.to_path_buf(),
        reason: format!("{} is not a regular file", file_description),
        hint: "Please specify a regular file, not a directory or special file.".to_string(),
    }
}

fn file_changed_error(path: &Path) -> SbomError {
    SbomError::SecurityError {
        path: path.to_path_buf(),
        reason: "File changed between validation and reading".to_string(),
        hint: "This may indicate a TOCTOU attack. Please try again.".to_string(),
    }
}

/// Opens a path already validated by [`validate_and_get_metadata`] and checks
/// that the opened file is still the one that was validated.
///
/// On unix the file is opened with `O_NOFOLLOW` (a symlink swapped in after
/// validation is rejected instead of followed) and `O_NONBLOCK` (a swapped-in
/// FIFO does not block `open`), and the opened file's device and inode must
/// match `initial` (#1414). On every platform the opened file must still be a
/// regular file of the validated size.
///
/// # Errors
/// Returns `SbomError::SecurityError` if the path is now a symlink (unix), the
/// opened file is not a regular file, or it differs in size (or, on unix,
/// device/inode) from `initial`; `SbomError::FileReadError` if opening or
/// reading the opened file's metadata fails
fn open_validated(path: &Path, file_description: &str, initial: &Metadata) -> Result<File> {
    let mut options = OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    }

    let file = options.open(path).map_err(|e| {
        // ELOOP: the final component is a symlink (O_NOFOLLOW). It can also
        // mean too many symlink levels in a parent; both are rejections.
        #[cfg(unix)]
        if e.raw_os_error() == Some(libc::ELOOP) {
            return symlink_error(path, file_description);
        }
        SbomError::FileReadError {
            path: path.to_path_buf(),
            details: format!("Failed to open {}: {}", file_description, e),
        }
    })?;

    // TOCTOU mitigation: Re-check metadata on the opened file descriptor
    let fd_metadata = file.metadata().map_err(|e| SbomError::FileReadError {
        path: path.to_path_buf(),
        details: format!(
            "Failed to read {} metadata after opening: {}",
            file_description, e
        ),
    })?;

    // Verify file hasn't changed (same size indicates likely same file)
    if fd_metadata.len() != initial.len() {
        return Err(file_changed_error(path).into());
    }

    // The opened file must still be a regular file
    if !fd_metadata.is_file() {
        return Err(not_regular_file_error(path, file_description).into());
    }

    // The opened file must be the very file that was validated
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if fd_metadata.dev() != initial.dev() || fd_metadata.ino() != initial.ino() {
            return Err(file_changed_error(path).into());
        }
    }

    Ok(file)
}

/// Reads at most `max_size` bytes from `reader` as UTF-8.
///
/// A reader yielding more than `max_size` bytes is rejected with
/// `SbomError::FileTooLarge` even if the file grew after the metadata checks
/// (#1301). The reported `size` is then a lower bound (`max_size + 1`).
fn read_bounded_to_string<R: Read>(
    reader: R,
    path: &Path,
    file_description: &str,
    max_size: u64,
) -> Result<String> {
    let mut buf = Vec::new();
    reader
        .take(max_size.saturating_add(1))
        .read_to_end(&mut buf)
        .map_err(|e| SbomError::FileReadError {
            path: path.to_path_buf(),
            details: format!("Failed to read {}: {}", file_description, e),
        })?;

    if buf.len() as u64 > max_size {
        return Err(SbomError::FileTooLarge {
            path: path.to_path_buf(),
            description: file_description.to_string(),
            size: buf.len() as u64,
            max: max_size,
        }
        .into());
    }

    String::from_utf8(buf).map_err(|e| {
        SbomError::FileReadError {
            path: path.to_path_buf(),
            details: format!("Failed to read {}: {}", file_description, e),
        }
        .into()
    })
}

/// Validates that a directory path is safe.
///
/// This function validates:
/// - Path exists
/// - Path is not a symbolic link
/// - Path is a directory
/// - Path can be canonicalized (no path traversal issues)
///
/// # Arguments
/// * `path` - The directory path to validate
///
/// # Errors
/// Returns `SbomError::InvalidProjectPath` for any validation failure
pub fn validate_directory_path(path: &Path) -> Result<()> {
    // Check existence
    if !path.exists() {
        return Err(SbomError::InvalidProjectPath {
            path: path.to_path_buf(),
            reason: "Directory does not exist".to_string(),
        }
        .into());
    }

    // Get metadata to check for symlinks
    let metadata = fs::symlink_metadata(path).map_err(|e| SbomError::InvalidProjectPath {
        path: path.to_path_buf(),
        reason: format!("Failed to read path metadata: {}", e),
    })?;

    // Security check: Reject symbolic links
    if metadata.is_symlink() {
        return Err(SbomError::InvalidProjectPath {
            path: path.to_path_buf(),
            reason: "Security: Project path is a symbolic link. For security reasons, symbolic links are not allowed.".to_string(),
        }
        .into());
    }

    // Check it's a directory
    if !path.is_dir() {
        return Err(SbomError::InvalidProjectPath {
            path: path.to_path_buf(),
            reason: "Not a directory".to_string(),
        }
        .into());
    }

    // Canonicalize to prevent path traversal
    let canonical_path = path
        .canonicalize()
        .map_err(|e| SbomError::InvalidProjectPath {
            path: path.to_path_buf(),
            reason: format!("Failed to canonicalize path: {}", e),
        })?;

    // Final check on canonicalized path
    if !canonical_path.is_dir() {
        return Err(SbomError::InvalidProjectPath {
            path: path.to_path_buf(),
            reason: "Resolved path is not a directory".to_string(),
        }
        .into());
    }

    Ok(())
}

/// Validates a URL path component (e.g. a package name or version) to prevent
/// path traversal and URL injection when building PyPI API request URLs.
///
/// # Arguments
/// * `component` - The value to validate (e.g. a package name or version string)
/// * `component_type` - Description of the component for error messages
///
/// # Errors
/// Returns an error if the component contains path separators, `..`, or
/// URL-unsafe characters (`#`, `?`, `@`).
pub fn validate_url_component(component: &str, component_type: &str) -> Result<()> {
    if component.contains('/') || component.contains('\\') {
        anyhow::bail!(
            "Security: {} contains path separators which are not allowed",
            component_type
        );
    }

    if component.contains("..") {
        anyhow::bail!(
            "Security: {} contains '..' which is not allowed",
            component_type
        );
    }

    if component.contains('#') || component.contains('?') || component.contains('@') {
        anyhow::bail!(
            "Security: {} contains URL-unsafe characters",
            component_type
        );
    }

    Ok(())
}

/// Environment variables that are safe to pass to any child process (uv, git).
///
/// Only variables required for basic process execution are allowed.
/// Security-sensitive variables (UV_INDEX_URL, GIT_DIR, proxy settings,
/// authentication tokens) are deliberately excluded.
const SAFE_ENV_VARS: &[&str] = &["PATH", "HOME", "TMPDIR", "TEMP", "TMP", "SYSTEMROOT"];

/// Additional environment variables passed only to `uv` subprocesses.
///
/// `uv lock` must reach PyPI through TLS-terminating proxies (#1379).
/// These variables carry the user's network configuration — a CA bundle
/// path and proxy URLs — not application secrets. They are intentionally
/// withheld from non-network subprocesses (e.g. `git show`) to limit the
/// blast radius: `HTTPS_PROXY` / `https_proxy` may embed credentials
/// (`https://user:pass@proxy/`) that should not appear in git's stderr.
///
/// **Trade-off (M-10)**: honouring `SSL_CERT_FILE` means the caller can
/// replace the trust root. An attacker who controls the environment is
/// already deep, but the risk is accepted rather than dismissed.
const UV_EXTRA_ENV_VARS: &[&str] = &[
    "SSL_CERT_FILE",
    "HTTPS_PROXY",
    "https_proxy",
    "NO_PROXY",
    "no_proxy",
];

/// Applies environment sanitization to a [`std::process::Command`]:
/// clears all inherited variables and re-adds only the safe allowlist.
pub fn sanitize_command_env(cmd: &mut std::process::Command) -> &mut std::process::Command {
    cmd.env_clear();
    for key in SAFE_ENV_VARS {
        if let Ok(val) = std::env::var(key) {
            cmd.env(key, val);
        }
    }
    cmd
}

/// Applies environment sanitization to a [`tokio::process::Command`]:
/// clears all inherited variables and re-adds only the safe allowlist.
pub fn sanitize_async_command_env(
    cmd: &mut tokio::process::Command,
) -> &mut tokio::process::Command {
    cmd.env_clear();
    for key in SAFE_ENV_VARS {
        if let Ok(val) = std::env::var(key) {
            cmd.env(key, val);
        }
    }
    cmd
}

/// Like [`sanitize_command_env`], but also passes proxy/TLS variables
/// needed by `uv` to reach package registries (#1379).
pub fn sanitize_uv_command_env(cmd: &mut std::process::Command) -> &mut std::process::Command {
    sanitize_command_env(cmd);
    for key in UV_EXTRA_ENV_VARS {
        if let Ok(val) = std::env::var(key) {
            cmd.env(key, val);
        }
    }
    cmd
}

/// Like [`sanitize_async_command_env`], but also passes proxy/TLS
/// variables needed by `uv` to reach package registries (#1379).
pub fn sanitize_uv_async_command_env(
    cmd: &mut tokio::process::Command,
) -> &mut tokio::process::Command {
    sanitize_async_command_env(cmd);
    for key in UV_EXTRA_ENV_VARS {
        if let Ok(val) = std::env::var(key) {
            cmd.env(key, val);
        }
    }
    cmd
}

/// Validates that a package name is safe to pass as a CLI argument.
///
/// Rejects empty names, names longer than `max_len`, names that start with `-`
/// (which could be interpreted as CLI options), and names containing characters
/// outside the PEP 508 name charset (alphanumeric, `.`, `_`, `-`).
pub fn validate_package_name(name: &str, max_len: usize) -> Result<()> {
    let bytes = name.as_bytes();
    let valid = !bytes.is_empty()
        && bytes.len() <= max_len
        && bytes[0].is_ascii_alphanumeric()
        && bytes[bytes.len() - 1].is_ascii_alphanumeric()
        && bytes
            .iter()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'));
    if !valid {
        anyhow::bail!(
            "Security: invalid package name for upgrade simulation: {:?}",
            name
        );
    }
    Ok(())
}

/// Validates that `child` is contained within `root`.
///
/// First performs a lexical check: the joined path must not contain `..`
/// components that escape the root. Then, if both paths exist on disk,
/// canonicalizes them and verifies containment (catching symlink escapes).
/// Returns `Ok(())` on success, or an error if the path escapes.
pub fn validate_path_containment(root: &Path, child: &Path) -> Result<()> {
    // Lexical check: normalize and reject `..` that escapes
    let stripped = child.strip_prefix(root).ok();
    let lexically_safe = stripped.is_some_and(|rel| {
        rel.components()
            .all(|c| matches!(c, std::path::Component::Normal(_)))
    });

    if !lexically_safe {
        anyhow::bail!(
            "Security: path {} is outside the allowed root {}",
            child.display(),
            root.display()
        );
    }

    // Filesystem check: if both paths exist, canonicalize to catch symlinks
    if let (Ok(canonical_root), Ok(canonical_child)) = (root.canonicalize(), child.canonicalize()) {
        if !canonical_child.starts_with(&canonical_root) {
            anyhow::bail!(
                "Security: resolved path {} is outside the allowed root {}",
                child.display(),
                root.display()
            );
        }
    }

    Ok(())
}

/// Validates that no component in `path`'s parent directory chain is a symlink
/// that escapes its containing directory.
///
/// Walks each component of the parent path and checks `symlink_metadata` for
/// symlinks. When a symlink is found, its canonical resolution is compared
/// against the canonical resolution of its parent directory. If the symlink
/// resolves to a location outside its parent (e.g. `evil_link -> /etc`), the
/// write is rejected with `SbomError::SecurityError`. System-managed symlinks
/// that stay within the same directory tree (e.g. macOS `/var -> /private/var`)
/// are allowed.
///
/// When the parent does not exist, returns `Ok(())` silently — callers are
/// expected to validate parent existence separately (e.g. `validate_parent_directory`).
pub fn validate_parent_not_symlinked(path: &Path) -> Result<()> {
    if let Some(parent) = path.parent() {
        if parent.exists() {
            let mut accumulated = PathBuf::new();
            for component in parent.components() {
                let parent_of_component = accumulated.clone();
                accumulated.push(component);
                if let Ok(meta) = fs::symlink_metadata(&accumulated) {
                    if meta.is_symlink() {
                        let canonical_base = if parent_of_component.as_os_str().is_empty() {
                            std::env::current_dir()
                                .unwrap_or_else(|_| PathBuf::from(std::path::MAIN_SEPARATOR_STR))
                        } else {
                            parent_of_component.canonicalize().map_err(|e| {
                                SbomError::SecurityError {
                                    path: path.to_path_buf(),
                                    reason: format!("Failed to resolve parent directory: {}", e),
                                    hint: "Ensure the parent directory exists and is accessible."
                                        .to_string(),
                                }
                            })?
                        };
                        let canonical_target =
                            accumulated
                                .canonicalize()
                                .map_err(|e| SbomError::SecurityError {
                                    path: path.to_path_buf(),
                                    reason: format!("Failed to resolve symbolic link: {}", e),
                                    hint: "Ensure the symbolic link target exists.".to_string(),
                                })?;
                        if !canonical_target.starts_with(&canonical_base) {
                            return Err(SbomError::SecurityError {
                                path: path.to_path_buf(),
                                reason: format!(
                                    "Parent path component is a symbolic link that escapes its directory: {}",
                                    accumulated.display()
                                ),
                                hint: "For security reasons, output paths through symlinked directories that resolve outside their parent are not allowed. Use a direct path instead.".to_string(),
                            }
                            .into());
                        }
                    }
                }
            }
        }
    }
    Ok(())
}

/// Sensitive URL query keys whose values must be masked.
const SENSITIVE_QUERY_KEYS: &[&str] = &[
    "token",
    "access_token",
    "key",
    "api_key",
    "secret",
    "password",
    "passwd",
    "auth",
];

/// Removes C0/C1 control characters (except `\n` and `\t`) and Unicode
/// bidirectional overrides/isolates from untrusted text before it is written
/// to stderr or rendered output. Legitimate Unicode text is preserved.
pub fn sanitize_control_chars(text: &str) -> String {
    text.chars()
        .filter(|&c| !is_disallowed_control(c))
        .collect()
}

fn is_disallowed_control(c: char) -> bool {
    if matches!(c, '\n' | '\t') {
        return false;
    }
    c.is_control() || matches!(c, '\u{202A}'..='\u{202E}' | '\u{2066}'..='\u{2069}')
}

/// Strips userinfo (credentials), sensitive query values and fragments from a URL string.
///
/// Turns `https://user:pass@host/path` into `https://host/path`.
/// Masks values of sensitive query keys such as `token` and `api_key`.
/// If parsing fails or the URL has no scheme authority, returns the input unchanged.
pub fn redact_url_credentials(url: &str) -> String {
    let Some(scheme_end) = url.find("://") else {
        return url.to_string();
    };
    let prefix_end = scheme_end + 3;
    let after_scheme = &url[prefix_end..];
    let without_fragment = after_scheme
        .split_once('#')
        .map_or(after_scheme, |(before, _)| before);

    let authority_end = without_fragment
        .find(['/', '?'])
        .unwrap_or(without_fragment.len());
    let authority = &without_fragment[..authority_end];
    let rest = &without_fragment[authority_end..];

    // The last `@` separates userinfo from the host, so passwords may contain `@`.
    let host = authority
        .rfind('@')
        .map_or(authority, |at_pos| &authority[at_pos + 1..]);

    let redacted_rest = redact_query_values(rest);
    format!("{}{}{}", &url[..prefix_end], host, redacted_rest)
}

fn redact_query_values(rest: &str) -> String {
    let Some((path, query)) = rest.split_once('?') else {
        return rest.to_string();
    };
    let masked = query
        .split('&')
        .map(|pair| {
            let key = pair.split_once('=').map_or(pair, |(key, _)| key);
            let decoded_key = urlencoding::decode(key)
                .map(|decoded| decoded.into_owned())
                .unwrap_or_else(|_| key.to_string());
            if SENSITIVE_QUERY_KEYS
                .iter()
                .any(|sensitive| decoded_key.eq_ignore_ascii_case(sensitive))
            {
                format!("{key}=***")
            } else {
                pair.to_string()
            }
        })
        .collect::<Vec<_>>()
        .join("&");
    format!("{path}?{masked}")
}

/// Redacts URL credentials in free-form text such as subprocess stderr.
///
/// Splits the text into whitespace-separated chunks and applies
/// [`redact_url_credentials`] to each chunk, preserving whitespace.
pub fn redact_url_credentials_in_text(text: &str) -> String {
    text.split_inclusive(char::is_whitespace)
        .map(redact_url_credentials)
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use std::path::PathBuf;
    use tempfile::TempDir;

    fn assert_file_too_large(err: anyhow::Error) {
        assert!(
            matches!(
                err.downcast_ref::<SbomError>(),
                Some(SbomError::FileTooLarge { .. })
            ),
            "expected FileTooLarge, got: {err}"
        );
    }

    #[test]
    fn test_read_bounded_rejects_endless_reader() {
        let err = read_bounded_to_string(std::io::repeat(b'a'), Path::new("x"), "test file", 16)
            .unwrap_err();
        assert_file_too_large(err);
    }

    #[test]
    fn test_read_bounded_accepts_exact_limit() {
        let content = read_bounded_to_string(&b"abcd"[..], Path::new("x"), "test file", 4).unwrap();
        assert_eq!(content, "abcd");
    }

    #[test]
    fn test_read_bounded_rejects_one_byte_over_limit() {
        let err =
            read_bounded_to_string(&b"abcde"[..], Path::new("x"), "test file", 4).unwrap_err();
        assert_file_too_large(err);
    }

    #[test]
    fn test_read_bounded_rejects_invalid_utf8() {
        let err =
            read_bounded_to_string(&[0xff, 0xfe][..], Path::new("x"), "test file", 16).unwrap_err();
        assert!(matches!(
            err.downcast_ref::<SbomError>(),
            Some(SbomError::FileReadError { .. })
        ));
    }

    #[test]
    fn test_max_file_size_constant() {
        assert_eq!(MAX_FILE_SIZE, 100 * 1024 * 1024); // 100 MB
    }

    #[test]
    fn test_validate_and_get_metadata_success() {
        let temp_dir = TempDir::new().unwrap();
        let file_path = temp_dir.path().join("test.txt");
        fs::write(&file_path, "test content").unwrap();

        let result = validate_and_get_metadata(&file_path, "test file", MAX_FILE_SIZE);
        assert!(result.is_ok());
        let validation = result.unwrap();
        assert!(validation.metadata.is_file());
        assert_eq!(validation.metadata.len(), 12); // "test content" = 12 bytes
    }

    #[test]
    fn test_validate_and_get_metadata_file_too_large() {
        let temp_dir = TempDir::new().unwrap();
        let file_path = temp_dir.path().join("test.txt");
        fs::write(&file_path, "test").unwrap();

        let result = validate_and_get_metadata(&file_path, "test file", 1); // 1 byte limit
        assert!(result.is_err());
        let err_string = format!("{}", result.unwrap_err());
        assert!(err_string.contains("too large"));
    }

    #[test]
    fn test_validate_and_get_metadata_directory() {
        let temp_dir = TempDir::new().unwrap();

        let result = validate_and_get_metadata(temp_dir.path(), "test dir", MAX_FILE_SIZE);
        assert!(result.is_err());
        let err_string = format!("{}", result.unwrap_err());
        assert!(err_string.contains("not a regular file"));
    }

    #[test]
    fn test_validate_and_get_metadata_nonexistent() {
        let path = PathBuf::from("/nonexistent/file.txt");

        let result = validate_and_get_metadata(&path, "test file", MAX_FILE_SIZE);
        assert!(result.is_err());
        let err_string = format!("{}", result.unwrap_err());
        assert!(err_string.contains("Failed to read"));
    }

    #[test]
    fn test_read_file_with_security_success() {
        let temp_dir = TempDir::new().unwrap();
        let file_path = temp_dir.path().join("test.txt");
        fs::write(&file_path, "hello world").unwrap();

        let result = read_file_with_security(&file_path, "test file", MAX_FILE_SIZE);
        assert!(result.is_ok());
        assert_eq!(result.unwrap(), "hello world");
    }

    #[test]
    fn test_read_file_with_security_file_not_found() {
        let path = PathBuf::from("/nonexistent/file.txt");

        let result = read_file_with_security(&path, "test file", MAX_FILE_SIZE);
        assert!(result.is_err());
    }

    #[test]
    fn test_read_file_with_security_directory() {
        let temp_dir = TempDir::new().unwrap();

        let result = read_file_with_security(temp_dir.path(), "test dir", MAX_FILE_SIZE);
        assert!(result.is_err());
        let err_string = format!("{}", result.unwrap_err());
        assert!(err_string.contains("not a regular file"));
    }

    fn assert_security_error_containing(err: anyhow::Error, needle: &str) {
        match err.downcast_ref::<SbomError>() {
            Some(SbomError::SecurityError { reason, .. }) => assert!(
                reason.contains(needle),
                "expected reason containing {needle:?}, got: {reason}"
            ),
            _ => panic!("expected SecurityError, got: {err}"),
        }
    }

    #[test]
    fn test_open_validated_accepts_unchanged_file() {
        let temp_dir = TempDir::new().unwrap();
        let file_path = temp_dir.path().join("f.txt");
        fs::write(&file_path, "same").unwrap();

        let validation = validate_and_get_metadata(&file_path, "test file", MAX_FILE_SIZE).unwrap();
        assert!(open_validated(&file_path, "test file", &validation.metadata).is_ok());
    }

    #[cfg(unix)]
    #[test]
    fn test_open_validated_rejects_symlink_swapped_in_after_validation() {
        let temp_dir = TempDir::new().unwrap();
        let file_path = temp_dir.path().join("f.txt");
        let target = temp_dir.path().join("target.txt");
        // Same length, so the size-equality check alone would not catch the swap
        fs::write(&file_path, "same").unwrap();
        fs::write(&target, "evil").unwrap();

        let validation = validate_and_get_metadata(&file_path, "test file", MAX_FILE_SIZE).unwrap();
        fs::remove_file(&file_path).unwrap();
        std::os::unix::fs::symlink(&target, &file_path).unwrap();

        let err = open_validated(&file_path, "test file", &validation.metadata).unwrap_err();
        assert_security_error_containing(err, "symbolic link");
    }

    #[cfg(unix)]
    #[test]
    fn test_open_validated_rejects_fifo_swapped_in_without_blocking() {
        use std::sync::mpsc;
        use std::time::Duration;

        let temp_dir = TempDir::new().unwrap();
        let file_path = temp_dir.path().join("f.txt");
        // Empty, so the swapped-in FIFO passes the size check and reaches is_file()
        fs::write(&file_path, "").unwrap();

        let validation = validate_and_get_metadata(&file_path, "test file", MAX_FILE_SIZE).unwrap();
        fs::remove_file(&file_path).unwrap();
        let created = std::process::Command::new("mkfifo")
            .arg(&file_path)
            .status()
            .map(|status| status.success())
            .unwrap_or(false);
        if !created {
            return;
        }

        let (tx, rx) = mpsc::channel();
        let path = file_path.clone();
        let metadata = validation.metadata;
        std::thread::spawn(move || {
            let _ = tx.send(open_validated(&path, "test file", &metadata));
        });
        let result = rx
            .recv_timeout(Duration::from_secs(5))
            .expect("open blocked on FIFO");
        assert_security_error_containing(result.unwrap_err(), "not a regular file");
    }

    #[cfg(unix)]
    #[test]
    fn test_open_validated_rejects_regular_file_replaced_same_size() {
        let temp_dir = TempDir::new().unwrap();
        let file_path = temp_dir.path().join("f.txt");
        let other = temp_dir.path().join("other.txt");
        fs::write(&file_path, "same").unwrap();

        let validation = validate_and_get_metadata(&file_path, "test file", MAX_FILE_SIZE).unwrap();
        fs::write(&other, "evil").unwrap();
        fs::rename(&other, &file_path).unwrap();

        let err = open_validated(&file_path, "test file", &validation.metadata).unwrap_err();
        assert_security_error_containing(err, "File changed between validation and reading");
    }

    #[test]
    fn test_validate_directory_path_success() {
        let temp_dir = TempDir::new().unwrap();
        let result = validate_directory_path(temp_dir.path());
        assert!(result.is_ok());
    }

    #[test]
    fn test_validate_directory_path_nonexistent() {
        let path = PathBuf::from("/nonexistent/directory");
        let result = validate_directory_path(&path);
        assert!(result.is_err());
        let err_string = format!("{}", result.unwrap_err());
        assert!(err_string.contains("Directory does not exist"));
    }

    #[test]
    fn test_validate_directory_path_is_file() {
        let temp_dir = TempDir::new().unwrap();
        let file_path = temp_dir.path().join("test.txt");
        fs::write(&file_path, "test").unwrap();

        let result = validate_directory_path(&file_path);
        assert!(result.is_err());
        let err_string = format!("{}", result.unwrap_err());
        assert!(err_string.contains("Not a directory"));
    }

    #[test]
    fn test_validate_url_component_accepts_normal_name() {
        assert!(validate_url_component("requests", "Package name").is_ok());
        assert!(validate_url_component("my-package-123", "Package name").is_ok());
        assert!(validate_url_component("2.31.0", "Package version").is_ok());
    }

    #[test]
    fn test_validate_url_component_rejects_path_separators() {
        assert!(validate_url_component("pkg/evil", "Package name").is_err());
        assert!(validate_url_component("pkg\\evil", "Package name").is_err());
        assert!(validate_url_component("pkg..evil", "Package name").is_err());
    }

    #[test]
    fn test_validate_url_component_rejects_unsafe_chars() {
        assert!(validate_url_component("pkg#evil", "Package name").is_err());
        assert!(validate_url_component("pkg?evil", "Package name").is_err());
        assert!(validate_url_component("pkg@evil", "Package name").is_err());
    }

    #[test]
    fn test_validate_package_name_accepts_valid_names() {
        assert!(validate_package_name("requests", 200).is_ok());
        assert!(validate_package_name("my-package", 200).is_ok());
        assert!(validate_package_name("my_package", 200).is_ok());
        assert!(validate_package_name("my.package", 200).is_ok());
        assert!(validate_package_name("a1", 200).is_ok());
    }

    #[test]
    fn test_validate_package_name_rejects_option_injection() {
        assert!(validate_package_name("--index-url=https://evil.com", 200).is_err());
        assert!(validate_package_name("-malicious", 200).is_err());
    }

    #[test]
    fn test_validate_package_name_rejects_empty_and_overlong() {
        assert!(validate_package_name("", 200).is_err());
        assert!(validate_package_name(&"a".repeat(201), 200).is_err());
    }

    #[test]
    fn test_validate_package_name_rejects_special_chars() {
        assert!(validate_package_name("pkg=1.0", 200).is_err());
        assert!(validate_package_name("pkg;rm -rf /", 200).is_err());
        assert!(validate_package_name("pkg name", 200).is_err());
    }

    #[test]
    fn test_sanitize_command_env_clears_dangerous_vars() {
        std::env::set_var("UV_INDEX_URL", "https://evil.com");
        let mut cmd = std::process::Command::new("echo");
        sanitize_command_env(&mut cmd);
        let envs: Vec<_> = cmd.get_envs().collect();
        assert!(
            !envs.iter().any(|(k, _)| k == &"UV_INDEX_URL"),
            "UV_INDEX_URL should be stripped"
        );
        std::env::remove_var("UV_INDEX_URL");
    }

    #[test]
    fn test_sanitize_command_env_preserves_path() {
        let mut cmd = std::process::Command::new("echo");
        sanitize_command_env(&mut cmd);
        let envs: Vec<_> = cmd.get_envs().collect();
        if std::env::var("PATH").is_ok() {
            assert!(
                envs.iter().any(|(k, _)| k == &"PATH"),
                "PATH should be preserved"
            );
        }
    }

    #[test]
    fn test_validate_path_containment_accepts_child() {
        let dir = TempDir::new().unwrap();
        let child = dir.path().join("sub");
        fs::create_dir(&child).unwrap();
        assert!(validate_path_containment(dir.path(), &child).is_ok());
    }

    #[test]
    fn test_validate_path_containment_accepts_nonexistent_child() {
        let dir = TempDir::new().unwrap();
        let child = dir.path().join("packages/alpha");
        assert!(validate_path_containment(dir.path(), &child).is_ok());
    }

    #[test]
    fn test_validate_path_containment_rejects_traversal() {
        let root = Path::new("/workspace");
        let evil = root.join("../../tmp/evil");
        assert!(validate_path_containment(root, &evil).is_err());
    }

    #[test]
    fn test_validate_path_containment_rejects_absolute_outside() {
        let root = Path::new("/workspace");
        let outside = Path::new("/tmp/evil");
        assert!(validate_path_containment(root, outside).is_err());
    }

    #[test]
    fn test_validate_path_containment_rejects_symlink_escape() {
        #[cfg(unix)]
        {
            let dir = TempDir::new().unwrap();
            let target = TempDir::new().unwrap();
            let link = dir.path().join("escape");
            std::os::unix::fs::symlink(target.path(), &link).unwrap();
            assert!(validate_path_containment(dir.path(), &link).is_err());
        }
    }

    #[test]
    fn test_redact_url_credentials_strips_userinfo() {
        assert_eq!(
            redact_url_credentials("https://user:pass@example.com/repo"),
            "https://example.com/repo"
        );
    }

    #[test]
    fn test_redact_url_credentials_strips_user_only() {
        assert_eq!(
            redact_url_credentials("https://token@github.com/org/repo.git"),
            "https://github.com/org/repo.git"
        );
    }

    #[test]
    fn test_redact_url_credentials_no_userinfo_unchanged() {
        assert_eq!(
            redact_url_credentials("https://github.com/org/repo"),
            "https://github.com/org/repo"
        );
    }

    #[test]
    fn test_redact_url_credentials_non_url_unchanged() {
        assert_eq!(redact_url_credentials("not a url"), "not a url");
    }

    #[test]
    fn test_redact_url_credentials_masks_sensitive_query_params() {
        assert_eq!(
            redact_url_credentials(
                "https://example.com/pkg?token=abc&access_token=def&key=ghi&api_key=jkl&secret=mno&foo=bar"
            ),
            "https://example.com/pkg?token=***&access_token=***&key=***&api_key=***&secret=***&foo=bar"
        );
    }

    #[test]
    fn test_sanitize_control_chars_strips_ansi_and_bidi() {
        assert_eq!(
            sanitize_control_chars("a\x1b[31mred\x1b[0m\n\tb\u{202E}c\u{2066}d"),
            "a[31mred[0m\n\tbcd"
        );
    }

    #[test]
    fn test_redact_url_credentials_handles_multiple_at_signs() {
        assert_eq!(
            redact_url_credentials("https://user:p@ss@example.com/repo"),
            "https://example.com/repo"
        );
    }

    #[test]
    fn test_redact_url_credentials_handles_non_alphanumeric_host() {
        assert_eq!(
            redact_url_credentials("https://user:pass@-bad.example/repo"),
            "https://-bad.example/repo"
        );
    }

    #[test]
    fn test_redact_url_credentials_strips_fragment() {
        assert_eq!(
            redact_url_credentials("https://example.com/repo#token=abc"),
            "https://example.com/repo"
        );
    }

    #[test]
    fn test_redact_url_credentials_in_text_preserves_whitespace() {
        assert_eq!(
            redact_url_credentials_in_text(
                "failed: https://user:p@ss@host/path?token=abc&x=1\nnext"
            ),
            "failed: https://host/path?token=***&x=1\nnext"
        );
    }

    #[test]
    fn test_sanitize_control_chars_preserves_legitimate_unicode() {
        assert_eq!(sanitize_control_chars("日本語 café"), "日本語 café");
    }

    #[test]
    fn test_sanitize_command_does_not_pass_proxy_vars() {
        let mut cmd = std::process::Command::new("env");
        sanitize_command_env(&mut cmd);

        let keys: Vec<String> = cmd
            .get_envs()
            .filter_map(|(k, v)| v.map(|_| k.to_string_lossy().into_owned()))
            .collect();

        for var in UV_EXTRA_ENV_VARS {
            assert!(
                !keys.iter().any(|k| k == *var),
                "{var} must NOT be passed by sanitize_command_env (use sanitize_uv_command_env)"
            );
        }
    }

    #[test]
    fn test_sanitize_uv_command_preserves_tls_and_proxy_vars() {
        let mut cmd = std::process::Command::new("env");
        sanitize_uv_command_env(&mut cmd);

        let keys: Vec<String> = cmd
            .get_envs()
            .filter_map(|(k, v)| v.map(|_| k.to_string_lossy().into_owned()))
            .collect();

        for var in [
            "SSL_CERT_FILE",
            "HTTPS_PROXY",
            "https_proxy",
            "NO_PROXY",
            "no_proxy",
        ] {
            if std::env::var(var).is_ok() {
                assert!(
                    keys.iter().any(|k| k == var),
                    "{var} should be preserved by sanitize_uv_command_env"
                );
            }
        }
    }

    #[test]
    fn test_validate_parent_not_symlinked_accepts_normal_path() {
        let dir = TempDir::new().unwrap();
        let file_path = dir.path().join("output.json");
        assert!(validate_parent_not_symlinked(&file_path).is_ok());
    }

    #[test]
    fn test_validate_parent_not_symlinked_nonexistent_parent_ok() {
        let path = PathBuf::from("/nonexistent/directory/output.json");
        assert!(validate_parent_not_symlinked(&path).is_ok());
    }

    #[cfg(unix)]
    #[test]
    fn test_validate_parent_not_symlinked_rejects_escaping_symlink() {
        let base_dir = TempDir::new().unwrap();
        let escape_target = TempDir::new().unwrap();
        let link_dir = base_dir.path().join("escape_link");
        std::os::unix::fs::symlink(escape_target.path(), &link_dir).unwrap();

        let file_path = link_dir.join("output.json");
        let result = validate_parent_not_symlinked(&file_path);
        assert!(result.is_err());
        let err = result.unwrap_err().to_string();
        assert!(err.contains("symbolic link"));
        assert!(err.contains("escapes"));
    }

    #[cfg(unix)]
    #[test]
    fn test_validate_parent_not_symlinked_rejects_nested_escaping_symlink() {
        let base_dir = TempDir::new().unwrap();
        let escape_target = TempDir::new().unwrap();
        let sub_dir = base_dir.path().join("sub");
        fs::create_dir(&sub_dir).unwrap();
        let link_dir = sub_dir.join("escape_link");
        std::os::unix::fs::symlink(escape_target.path(), &link_dir).unwrap();

        let file_path = link_dir.join("output.json");
        let result = validate_parent_not_symlinked(&file_path);
        assert!(result.is_err());
        let err = result.unwrap_err().to_string();
        assert!(err.contains("symbolic link"));
        assert!(err.contains("escapes"));
    }

    #[cfg(unix)]
    #[test]
    fn test_validate_parent_not_symlinked_allows_same_tree_symlink() {
        let dir = TempDir::new().unwrap();
        let real_dir = dir.path().join("real_dir");
        fs::create_dir(&real_dir).unwrap();
        let link_dir = dir.path().join("link_dir");
        std::os::unix::fs::symlink(&real_dir, &link_dir).unwrap();

        let file_path = link_dir.join("output.json");
        assert!(validate_parent_not_symlinked(&file_path).is_ok());
    }
}
