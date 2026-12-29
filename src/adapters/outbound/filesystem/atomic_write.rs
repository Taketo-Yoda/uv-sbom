use std::io::Write;
use std::path::Path;

/// Atomically writes `content` to `path`.
///
/// Writes to a temporary file in the same directory, syncs it, then renames it
/// over the destination. A crash or write failure leaves the existing file
/// intact instead of truncating it in place.
pub(super) fn atomic_write(path: &Path, content: &[u8]) -> std::io::Result<()> {
    let parent = path
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let mut temp = tempfile::NamedTempFile::new_in(parent)?;
    temp.write_all(content)?;
    temp.as_file().sync_all()?;
    temp.persist(path).map_err(|error| error.error)?;
    Ok(())
}
