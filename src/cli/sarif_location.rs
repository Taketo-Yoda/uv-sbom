use std::path::Path;

const LOCKFILE_NAME: &str = "uv.lock";

/// Returns the scanned `uv.lock` path relative to the enclosing git repository
/// root, using forward slashes on every platform.
///
/// Walks up from the canonicalized `project_dir` to the first ancestor that
/// contains a `.git` entry (directory **or** file — worktrees and submodules
/// use a file). Returns `"uv.lock"` when no repository root is found, when
/// the project directory **is** the repository root, or when canonicalization
/// fails.
pub fn resolve_lockfile_uri(project_dir: &Path) -> String {
    let canonical = match project_dir.canonicalize() {
        Ok(p) => p,
        Err(_) => return LOCKFILE_NAME.to_string(),
    };

    for ancestor in canonical.ancestors() {
        if ancestor.join(".git").exists() {
            let relative = match canonical.strip_prefix(ancestor) {
                Ok(rel) => rel,
                Err(_) => return LOCKFILE_NAME.to_string(),
            };
            if relative.as_os_str().is_empty() {
                return LOCKFILE_NAME.to_string();
            }
            let components: Vec<&str> = relative
                .components()
                .map(|c| c.as_os_str().to_str().unwrap_or(""))
                .collect();
            let mut uri = components.join("/");
            uri.push('/');
            uri.push_str(LOCKFILE_NAME);
            return uri;
        }
    }

    LOCKFILE_NAME.to_string()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use tempfile::TempDir;

    #[test]
    fn test_project_at_repository_root() {
        let tmp = TempDir::new().unwrap();
        fs::create_dir(tmp.path().join(".git")).unwrap();
        assert_eq!(resolve_lockfile_uri(tmp.path()), "uv.lock");
    }

    #[test]
    fn test_project_in_subdirectory() {
        let tmp = TempDir::new().unwrap();
        fs::create_dir(tmp.path().join(".git")).unwrap();
        let sub = tmp.path().join("sub").join("project");
        fs::create_dir_all(&sub).unwrap();
        assert_eq!(resolve_lockfile_uri(&sub), "sub/project/uv.lock");
    }

    #[test]
    fn test_nested_multi_level_path() {
        let tmp = TempDir::new().unwrap();
        fs::create_dir(tmp.path().join(".git")).unwrap();
        let deep = tmp.path().join("a").join("b").join("c");
        fs::create_dir_all(&deep).unwrap();
        assert_eq!(resolve_lockfile_uri(&deep), "a/b/c/uv.lock");
    }

    #[test]
    fn test_git_as_file() {
        let tmp = TempDir::new().unwrap();
        fs::write(tmp.path().join(".git"), "gitdir: ../other.git").unwrap();
        let sub = tmp.path().join("pkg");
        fs::create_dir(&sub).unwrap();
        assert_eq!(resolve_lockfile_uri(&sub), "pkg/uv.lock");
    }

    #[test]
    fn test_no_repository() {
        let tmp = TempDir::new().unwrap();
        let sub = tmp.path().join("orphan");
        fs::create_dir(&sub).unwrap();
        assert_eq!(resolve_lockfile_uri(&sub), "uv.lock");
    }

    #[test]
    fn test_nonexistent_directory_returns_fallback() {
        let path = Path::new("/nonexistent/path/that/does/not/exist");
        assert_eq!(resolve_lockfile_uri(path), "uv.lock");
    }
}
