use super::atomic_write::atomic_write;
use crate::i18n::{Locale, Messages};
use crate::ports::outbound::OutputPresenter;
use crate::shared::error::SbomError;
use crate::shared::security::validate_parent_not_symlinked;
use crate::shared::Result;
use std::fs;
use std::io::{self, Write};
use std::path::{Path, PathBuf};

/// FileSystemWriter adapter for writing output to files
///
/// This adapter implements the OutputPresenter port for file output.
pub struct FileSystemWriter {
    output_path: PathBuf,
    locale: Locale,
}

impl FileSystemWriter {
    pub fn new(output_path: PathBuf, locale: Locale) -> Self {
        Self {
            output_path,
            locale,
        }
    }

    /// Validates that the parent directory exists before writing
    fn validate_parent_directory(&self) -> Result<()> {
        if let Some(parent) = self.output_path.parent() {
            if !parent.exists() && parent != Path::new("") {
                return Err(SbomError::FileWriteError {
                    path: self.output_path.clone(),
                    details: format!("Parent directory does not exist: {}", parent.display()),
                }
                .into());
            }
        }
        Ok(())
    }

    /// Security validation before writing:
    /// - Reject if output path is a symlink (including dangling symlinks)
    /// - Validate parent directory chain doesn't contain symlinks
    fn validate_output_security(&self) -> Result<()> {
        // symlink_metadata does not follow symlinks and succeeds on dangling
        // symlinks, so this catches both live and dangling symlink targets.
        if let Ok(meta) = fs::symlink_metadata(&self.output_path) {
            if meta.is_symlink() {
                return Err(SbomError::FileWriteError {
                    path: self.output_path.clone(),
                    details: "Refusing to write through symbolic link".to_string(),
                }
                .into());
            }
        }

        validate_parent_not_symlinked(&self.output_path)?;

        Ok(())
    }
}

impl OutputPresenter for FileSystemWriter {
    fn present(&self, content: &str) -> Result<()> {
        // Security validations
        self.validate_parent_directory()?;
        self.validate_output_security()?;

        // Safe to write now
        atomic_write(&self.output_path, content.as_bytes()).map_err(|e| {
            SbomError::FileWriteError {
                path: self.output_path.clone(),
                details: e.to_string(),
            }
        })?;

        let msgs = Messages::for_locale(self.locale);
        eprintln!(
            "{}",
            Messages::format(
                msgs.output_complete,
                &[&self.output_path.display().to_string()]
            )
        );
        Ok(())
    }
}

/// StdoutPresenter adapter for writing output to stdout
///
/// This adapter implements the OutputPresenter port for stdout output.
pub struct StdoutPresenter;

impl StdoutPresenter {
    pub fn new() -> Self {
        Self
    }
}

impl Default for StdoutPresenter {
    fn default() -> Self {
        Self::new()
    }
}

impl OutputPresenter for StdoutPresenter {
    fn present(&self, content: &str) -> Result<()> {
        io::stdout()
            .write_all(content.as_bytes())
            .map_err(|e| anyhow::anyhow!("Failed to write to stdout: {}", e))?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::i18n::Locale;
    use tempfile::TempDir;

    #[test]
    fn test_file_writer_success() {
        let temp_dir = TempDir::new().unwrap();
        let output_path = temp_dir.path().join("output.json");

        let writer = FileSystemWriter::new(output_path.clone(), Locale::En);
        let result = writer.present("test content");

        assert!(result.is_ok());
        let written_content = fs::read_to_string(&output_path).unwrap();
        assert_eq!(written_content, "test content");
    }

    #[test]
    fn test_file_writer_replaces_file_atomically_instead_of_truncating_in_place() {
        let temp_dir = TempDir::new().unwrap();
        let output_path = temp_dir.path().join("output.json");
        let hard_link_path = temp_dir.path().join("output_hard_link.json");

        fs::write(&output_path, "old content").unwrap();
        fs::hard_link(&output_path, &hard_link_path).unwrap();

        let writer = FileSystemWriter::new(output_path.clone(), Locale::En);
        writer.present("new content").unwrap();

        assert_eq!(fs::read_to_string(&output_path).unwrap(), "new content");
        assert_eq!(
            fs::read_to_string(&hard_link_path).unwrap(),
            "old content",
            "an atomic replace must create a new file, not truncate the existing inode"
        );
    }

    #[test]
    fn test_file_writer_parent_directory_not_found() {
        let output_path = PathBuf::from("/nonexistent/directory/output.json");

        let writer = FileSystemWriter::new(output_path, Locale::En);
        let result = writer.present("test content");

        assert!(result.is_err());
        let err_string = format!("{}", result.unwrap_err());
        assert!(err_string.contains("Parent directory does not exist"));
    }

    #[cfg(unix)]
    #[test]
    fn test_file_writer_symlink_rejected() {
        let temp_dir = TempDir::new().unwrap();
        let real_path = temp_dir.path().join("real.json");
        let link_path = temp_dir.path().join("link.json");

        fs::write(&real_path, "").unwrap();
        std::os::unix::fs::symlink(&real_path, &link_path).unwrap();

        let writer = FileSystemWriter::new(link_path, Locale::En);
        let result = writer.present("test content");

        assert!(result.is_err());
        let err = result.unwrap_err().to_string();
        assert!(err.contains("symbolic link"));
    }

    #[cfg(unix)]
    #[test]
    fn test_file_writer_dangling_symlink_rejected() {
        let temp_dir = TempDir::new().unwrap();
        let link_path = temp_dir.path().join("dangling.json");

        std::os::unix::fs::symlink("/nonexistent/target", &link_path).unwrap();

        let writer = FileSystemWriter::new(link_path, Locale::En);
        let result = writer.present("test content");

        assert!(result.is_err());
        let err = result.unwrap_err().to_string();
        assert!(err.contains("symbolic link"));
    }

    #[cfg(unix)]
    #[test]
    fn test_file_writer_symlinked_parent_rejected() {
        let base_dir = TempDir::new().unwrap();
        let escape_target = TempDir::new().unwrap();
        let link_dir = base_dir.path().join("escape_link");
        std::os::unix::fs::symlink(escape_target.path(), &link_dir).unwrap();

        let output_path = link_dir.join("output.json");
        let writer = FileSystemWriter::new(output_path, Locale::En);
        let result = writer.present("test content");

        assert!(result.is_err());
        let err = result.unwrap_err().to_string();
        assert!(err.contains("symbolic link"));
    }

    #[test]
    fn test_stdout_presenter_success() {
        let presenter = StdoutPresenter::new();
        // We can't easily test stdout output, but we can verify it doesn't error
        // In a real test environment, we'd capture stdout
        let result = presenter.present("test output\n");
        assert!(result.is_ok());
    }
}
